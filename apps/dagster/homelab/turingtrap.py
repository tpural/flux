"""TuringTrap's attackers: copy new honeypot events out of tremolo's logs, and group the addresses
that look like the same tooling.

    events -> visits (and their signals) -> campaigns -> campaign_records (for tremolo's page)
"""

import itertools
import json
import os
from collections import Counter, defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dagster as dg
import psycopg2
import requests
from psycopg2.extras import Json, execute_values

import patterns

LOGS = os.environ.get("TREMOLO_LOGS_URL", "http://tremolo-logs-server.tremolo:9428")
SYNC_MINUTES = int(os.environ.get("TURINGTRAP_SYNC_MINUTES", "10"))
STREAM = '{service.name="turingtrap"}'
TYPES = ("session_start", "client_info", "auth_attempt", "command", "download", "upload",
         "forward_request", "password_prompt", "session_end")
WANTED = f'{STREAM} type:in({",".join(TYPES)}) session:* !(type:=auth_attempt method:=none)'
# Not worth keeping: the same on every event, or already a column.
DROP = {"_msg", "_time", "_stream", "_stream_id", "type", "session", "src_ip", "source", "category",
        "test", "sensor_version", "ciphers", "kex", "macs", "host_key", "compression"}
FIRST_READ = timedelta(days=30)
# Events come late when the honeypot's link is down, so each read goes back a little. The daily
# catch-up goes back further.
OVERLAP = timedelta(hours=2)
WINDOW = timedelta(hours=6)
LOOK_BACK_DAYS = 90
# Above this many addresses, link them in a chain rather than every pair.
ALL_PAIRS = 60


@contextmanager
def database():
    conn = psycopg2.connect(
        host=os.environ.get("TURINGTRAP_PG_HOST", "postgres.postgres.svc.cluster.local"),
        port=os.environ.get("TURINGTRAP_PG_PORT", "5432"),
        user="turingtrap", dbname="turingtrap", password=os.environ["TURINGTRAP_PG_PASSWORD"],
        connect_timeout=10)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def writing():
    """One writer at a time: a catch-up and a sync may overlap."""
    with database() as conn:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_lock(7411)")
            cur.execute(Path(__file__).with_name("schema.sql").read_text())
        yield conn


def query(text: str):
    """Rows of a LogsQL query, one at a time."""
    with requests.post(f"{LOGS}/select/logsql/query", data={"query": text}, stream=True, timeout=(10, 120)) as r:
        r.raise_for_status()
        for line in r.iter_lines():
            if line:
                yield json.loads(line)


def state(cur, key: str) -> str | None:
    cur.execute("SELECT value FROM sync_state WHERE key = %s", (key,))
    row = cur.fetchone()
    return row[0] if row else None


def set_state(cur, key: str, value: str) -> None:
    cur.execute("INSERT INTO sync_state VALUES (%s, %s) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, value))


def stamp(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(t: str) -> datetime:
    """Log times have nanoseconds; Python stops at micro."""
    whole, _, rest = t.rstrip("Z").partition(".")
    return datetime.fromisoformat(f"{whole}.{rest[:6]:0<6}+00:00")


def nanos(t: str) -> str:
    """One length, so that times sort as text without losing the nanoseconds."""
    whole, _, rest = t.rstrip("Z").partition(".")
    return f"{whole}.{rest:0<9}"


def row(e: dict) -> tuple:
    data = {k: patterns.clean(v) for k, v in e.items() if k not in DROP}
    key = json.dumps([e["session"], e["_time"], e["type"], data], sort_keys=True)
    return patterns.digest(key)[:32], parse(e["_time"]), e["session"], e["src_ip"], e["type"], Json(data)


class SyncConfig(dg.Config):
    look_back_hours: int = 0  # read at least this far back, whatever was read before


@dg.asset(group_name="turingtrap", description="Honeypot events, copied from tremolo's logs. Only what is new is read.")
def events(context: dg.AssetExecutionContext, config: SyncConfig) -> dg.MaterializeResult:
    now = datetime.now(timezone.utc)
    added = read = 0
    with writing() as conn:
        with conn, conn.cursor() as cur:
            newest = state(cur, "bookmark")
            own = list(query(f"_time:30d {STREAM} test:=true | stats by (src_ip) count() n"))
            for o in own:
                cur.execute("INSERT INTO own_addresses VALUES (%s) ON CONFLICT DO NOTHING", (o["src_ip"],))
            for table in ("events", "visits"):
                cur.execute(f"DELETE FROM {table} WHERE src_ip IN (SELECT src_ip FROM own_addresses)")
            cur.execute("SELECT host(src_ip) FROM own_addresses")
            own = {ip for (ip,) in cur}
        since = parse(newest) - OVERLAP if newest else now - FIRST_READ
        if config.look_back_hours:
            since = min(since, now - timedelta(hours=config.look_back_hours))
        while since < now:
            until = min(since + WINDOW, now)
            found = list(query(f"_time:[{stamp(since)}, {stamp(until + timedelta(seconds=1))}) {WANTED}"))
            read += len(found)
            # The rows and the bookmark are saved together: a failed run loses nothing.
            with conn, conn.cursor() as cur:
                rows = [row(e) for e in found if e["src_ip"] not in own]
                new = execute_values(
                    cur, "INSERT INTO events (id, at, session, src_ip, type, data) VALUES %s "
                         "ON CONFLICT DO NOTHING RETURNING 1", rows, page_size=1000, fetch=True) if rows else []
                added += len(new)
                newest = max([newest or ""] + [nanos(e["_time"]) for e in found])
                if newest:
                    set_state(cur, "bookmark", newest)
            since = until
    context.log.info("read %d events, %d of them new", read, added)
    return dg.MaterializeResult(metadata={"read": read, "new": added, "up_to": newest or "nothing yet"})


@dg.asset(group_name="turingtrap", deps=[events],
          description="One row per visit, and what identifies its tooling: scripts, servers, files, logins.")
def visits(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    done = 0
    with writing() as conn:
        with conn, conn.cursor() as cur:
            if state(cur, "rules") != str(patterns.RULES_VERSION):
                context.log.info("the rules changed: working out every visit again")
                cur.execute("UPDATE events SET pending = true WHERE NOT pending")
                set_state(cur, "rules", str(patterns.RULES_VERSION))
        while True:
            with conn, conn.cursor() as cur:
                cur.execute("SELECT DISTINCT session FROM events WHERE pending LIMIT 500")
                sessions = [s for (s,) in cur]
                if not sessions:
                    break
                cur.execute("SELECT session, at, host(src_ip), type, data FROM events "
                            "WHERE session = ANY(%s::uuid[]) ORDER BY session, at, (data->>'t_ms')::bigint, id", (sessions,))
                by_session = defaultdict(list)
                for s, at, ip, kind, data in cur:
                    by_session[s].append({"at": at, "ip": ip, "type": kind, "data": data})
                rows, lines, seen = [], [], []
                for s, ev in by_session.items():
                    v, commands, found = patterns.signals(ev)
                    ip = ev[0]["ip"]
                    found.add(("network", patterns.network(ip)))
                    rows.append((s, ip, ev[0]["data"].get("persona"), ev[0]["at"], v["ended_at"], v["client"],
                                 v["hassh"], v["attempts"], v["logged_in"], v["username"], v["password"],
                                 v["commands"], v["typical_gap_ms"]))
                    lines += [(s, n, c) for n, c in enumerate(commands, 1)]
                    seen += [(s, kind, patterns.digest(value), value) for kind, value in found]
                cur.execute("DELETE FROM visits WHERE session = ANY(%s::uuid[])", (sessions,))
                execute_values(cur, "INSERT INTO visits VALUES %s", rows)
                if lines:
                    execute_values(cur, "INSERT INTO commands VALUES %s", lines)
                execute_values(cur, "INSERT INTO signals (kind, hash, value) VALUES %s ON CONFLICT DO NOTHING",
                               sorted({x[1:] for x in seen}), page_size=1000)
                execute_values(cur, "INSERT INTO sightings SELECT s.id, v.session::uuid FROM (VALUES %s) v (session, kind, hash) "
                                    "JOIN signals s USING (kind, hash)", [x[:3] for x in seen], page_size=1000)
                cur.execute("UPDATE events SET pending = false WHERE pending AND session = ANY(%s::uuid[])", (sessions,))
                done += len(sessions)
        with conn, conn.cursor() as cur:
            cur.execute("DELETE FROM signals s WHERE NOT EXISTS (SELECT FROM sightings x WHERE x.signal_id = s.id)")
            cur.execute("SELECT count(*), count(DISTINCT src_ip) FROM visits")
            total, addresses = cur.fetchone()
    return dg.MaterializeResult(metadata={"updated": done, "visits": total, "addresses": addresses})


def link(addresses_by_signal: dict[tuple[str, int], set[str]]) -> list[tuple[str, str, float, dict]]:
    """Every pair of addresses related closely enough, from {(kind, signal): addresses with it}."""
    shared: dict[tuple[str, str], Counter] = defaultdict(Counter)
    commands: Counter = Counter()
    for (kind, _), ips in addresses_by_signal.items():
        if kind == "command":
            commands.update(ips)
        if kind not in patterns.WEIGHTS or len(ips) < 2:
            continue
        ordered = sorted(ips)
        pairs = itertools.combinations(ordered, 2) if len(ips) <= ALL_PAIRS else zip(ordered, ordered[1:])
        for pair in pairs:
            shared[pair][kind] += 1
    for (kind, _), ips in addresses_by_signal.items():
        # A login many use is just a common password.
        if kind in patterns.SUPPORT and 2 <= len(ips) <= (3 if kind == "login" else ALL_PAIRS):
            for pair in itertools.combinations(sorted(ips), 2):
                if pair in shared:
                    shared[pair][kind] += 1
    out = []
    for (a, b), kinds in shared.items():
        both = kinds["command"]
        overlap = both / (commands[a] + commands[b] - both) if both else 0.0
        sure, reasons = patterns.score(kinds, overlap, both)
        if sure >= patterns.LINK_AT:
            out.append((a, b, sure, reasons))
    return out


@dg.asset(group_name="turingtrap", deps=[visits],
          description="Addresses that are likely related, and why. Shared tooling, not proof of one operator.")
def campaigns(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    with writing() as conn, conn, conn.cursor() as cur:
        cur.execute("SELECT s.kind, s.id, array_agg(DISTINCT host(v.src_ip)) FROM signals s "
                    "JOIN sightings x ON x.signal_id = s.id JOIN visits v USING (session) "
                    "WHERE v.started_at > now() - %s * interval '1 day' GROUP BY s.id", (LOOK_BACK_DAYS,))
        links = link({(kind, i): set(ips) for kind, i, ips in cur})
        cur.execute("DELETE FROM links")
        if links:
            execute_values(cur, "INSERT INTO links VALUES %s", [(a, b, s, Json(r)) for a, b, s, r in links])
        # Groups keep their number, name and notes as they grow: each takes the campaign it shares
        # the most addresses with.
        cur.execute("SELECT campaign_id, host(src_ip) FROM campaign_members")
        known = defaultdict(set)
        for c, ip in cur:
            known[c].add(ip)
        cur.execute("UPDATE campaigns SET active = false")
        found = patterns.groups([(a, b) for a, b, _, _ in links])
        fresh = 0
        for group in found:
            best = max(known, key=lambda c: (len(known[c] & group), -c), default=None)
            if best is not None and known[best] & group:
                del known[best]
                cur.execute("UPDATE campaigns SET active = true WHERE id = %s", (best,))
                cur.execute("DELETE FROM campaign_members WHERE campaign_id = %s", (best,))
            else:
                cur.execute("INSERT INTO campaigns DEFAULT VALUES RETURNING id")
                best = cur.fetchone()[0]
                fresh += 1
            execute_values(cur, "INSERT INTO campaign_members VALUES %s", [(best, ip) for ip in group])
    context.log.info("%d campaigns, %d of them new", len(found), fresh)
    return dg.MaterializeResult(metadata={"campaigns": len(found), "new": fresh, "links": len(links),
                                          "addresses": sum(map(len, found))})


# Evidence worth showing as it is: short, and something to search other logs for.
SHOWN = {"relay": "Relay", "download_host": "Server", "upload": "Files"}


def records(cur) -> list[dict]:
    """The active campaigns as log records: one each, one for each member and one for each link
    between two. Names the campaigns that have no name yet. To rename one, change campaigns.name."""
    cur.execute("SELECT name FROM campaigns WHERE name IS NOT NULL")
    taken = {name for (name,) in cur}
    cur.execute("SELECT id, name, addresses, members, visits, first_seen, last_seen FROM campaign_summary "
                "WHERE active ORDER BY id")
    out = []
    for c, name, size, members, n_visits, first, last in cur.fetchall():
        cur.execute("SELECT host(a), host(b), score, reasons FROM links WHERE host(a) = ANY(%s) AND host(b) = ANY(%s)",
                    (members, members))
        pairs = cur.fetchall()
        kinds, best = defaultdict(set), defaultdict(float)
        for a, b, sure, reasons in pairs:
            for ip in (a, b):
                kinds[ip] |= set(reasons)
                best[ip] = max(best[ip], sure)
        everything = set().union(*kinds.values())
        cur.execute("SELECT kind, value FROM campaign_signals WHERE campaign_id = %s AND kind = ANY(%s) "
                    "ORDER BY addresses DESC, value", (c, list(SHOWN)))
        shown = defaultdict(list)
        for kind, value in cur:
            shown[kind].append(value[:60])
        cur.execute("SELECT DISTINCT c.line FROM commands c JOIN visits v USING (session) WHERE host(v.src_ip) = ANY(%s) LIMIT 2000",
                    (members,))
        doing = patterns.goals([line for (line,) in cur], everything)
        title = name
        if not title:
            title = patterns.group_name(doing, taken)
            taken.add(title)
            cur.execute("UPDATE campaigns SET name = %s WHERE id = %s", (title, c))
        cur.execute("SELECT host(src_ip), count(*), max(started_at), sum(commands) FROM visits WHERE host(src_ip) = ANY(%s) "
                    "GROUP BY src_ip ORDER BY 3 DESC", (members,))
        people = cur.fetchall()
        # A group is as sure as its weakest member.
        sure = min(best.values())
        common = {"campaign": c, "name": title, "doing": doing}
        out.append({**common, "type": "campaign", "_msg": f"{title}: {size} related addresses", "addresses": size,
                    "strength": "Likely" if sure >= 0.85 else "Possible", "why": patterns.why(everything),
                    "evidence": " \u00b7 ".join(f"{SHOWN[k]}: {', '.join(v[:4])}" for k, v in shown.items()),
                    "newest": people[0][0], "others": ", ".join(ip for ip, *_ in people[1:6]) + (", \u2026" if size > 6 else ""),
                    "visits": n_visits, "first": first.isoformat(), "last": last.isoformat()})
        out += [{**common, "type": "campaign_member", "_msg": f"{ip} is in {title}", "address": ip,
                 "why": patterns.why(kinds[ip]), "visits": n, "commands": ran, "last": seen.isoformat()}
                for ip, n, seen, ran in people]
        # Dated by when they were seen, so the page's time range picks them; `total` says how many more.
        out += [{**common, "type": "campaign_link", "_msg": f"{a} and {b} are linked", "a": a, "b": b, "_time": when.isoformat(),
                 "why": patterns.why(reasons), "score": round(sure, 2), "total": size}
                for a, b, sure, reasons, when in patterns.shown_links([(ip, seen) for ip, _, seen, _ in people], pairs)]
    return out


@dg.asset(group_name="turingtrap", deps=[campaigns],
          description="The campaigns as log records, for the TuringTrap page in tremolo.")
def campaign_records(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    with writing() as conn, conn, conn.cursor() as cur:
        rows = records(cur)
    # The honeypot's own service name, because upkeeper (the AI agent) is kept out of that: this is
    # attackers' text too. `address`, not `src_ip`, so nobody looks like they were just here.
    now = datetime.now(timezone.utc).isoformat()
    # A record's own _time wins: a link is dated by when its addresses were seen.
    common = {"_time": now, "run": context.run_id, "service.name": "turingtrap", "source": "dagster"}
    # A heartbeat too, so the page can tell "no groups" from "not running".
    rows.append({"type": "campaign_sync", "_msg": f"{len(rows)} campaign records written"})
    body = "\n".join(json.dumps({k: str(v) for k, v in {**common, **r}.items()}) for r in rows)
    r = requests.post(f"{LOGS}/insert/jsonline", params={"_stream_fields": "service.name,source"},
                      data=body.encode(), headers={"Content-Type": "application/stream+json"}, timeout=30)
    r.raise_for_status()
    return dg.MaterializeResult(metadata={"records": len(rows)})


sync = dg.define_asset_job("turingtrap_sync", selection=dg.AssetSelection.groups("turingtrap"),
                           executor_def=dg.in_process_executor,
                           description="Reads new honeypot events and updates the campaigns.")


@dg.sensor(job=sync, minimum_interval_seconds=SYNC_MINUTES * 60, default_status=dg.DefaultSensorStatus.RUNNING,
           description="Starts a sync when the honeypot has logged something since the last one.")
def turingtrap_new_logs(context: dg.SensorEvaluationContext):
    busy = context.instance.get_runs(limit=1, filters=dg.RunsFilter(
        job_name=sync.name, statuses=[dg.DagsterRunStatus.QUEUED, dg.DagsterRunStatus.NOT_STARTED,
                                      dg.DagsterRunStatus.STARTING, dg.DagsterRunStatus.STARTED]))
    if busy:
        return dg.SkipReason("the last sync is still running")
    with database() as conn, conn.cursor() as cur:
        cur.execute("SELECT to_regclass('sync_state') IS NOT NULL")
        bookmark = state(cur, "bookmark") if cur.fetchone()[0] else None
    if bookmark is None:
        return dg.RunRequest()
    new = int(next(query(f"_time:>{bookmark}Z {WANTED} | stats count() n"))["n"])
    if not new:
        return dg.SkipReason(f"nothing new since {bookmark[:19]} UTC")
    context.log.info("%d new events", new)
    return dg.RunRequest()


@dg.op
def delete_old_runs(context: dg.OpExecutionContext) -> None:
    """Dagster's own history of runs, which it would keep forever."""
    before = datetime.now(timezone.utc) - timedelta(days=30)
    old = context.instance.get_run_records(dg.RunsFilter(created_before=before), limit=1000)
    for r in old:
        context.instance.delete_run(r.dagster_run.run_id)
    context.log.info("deleted %d runs older than 30 days", len(old))


@dg.job(executor_def=dg.in_process_executor, description="Deletes Dagster's records of runs older than 30 days.")
def tidy():
    delete_old_runs()


@dg.schedule(job=sync, cron_schedule="20 4 * * *", execution_timezone="America/Chicago",
             default_status=dg.DefaultScheduleStatus.RUNNING,
             description="Reads the last three days again, for events that came late.")
def turingtrap_catch_up():
    return dg.RunRequest(run_config={"ops": {"events": {"config": {"look_back_hours": 72}}}})


tidy_daily = dg.ScheduleDefinition(job=tidy, cron_schedule="50 4 * * *", execution_timezone="America/Chicago",
                                   default_status=dg.DefaultScheduleStatus.RUNNING)

defs = dg.Definitions(assets=[events, visits, campaigns, campaign_records], jobs=[sync, tidy], sensors=[turingtrap_new_logs],
                      schedules=[turingtrap_catch_up, tidy_daily])
