"""Reviews TuringTrap's visitors: what gave the honeypot away, or wasn't recorded.

    visits -> proven_gaps (every sync, code only)
              daily_review (once a day, one question to a strong model) -> issues

Nothing is posted to GitHub unless TURINGTRAP_ISSUES is "on"; until then `issues` shows what it would do.
"""

import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import dagster as dg
import requests

import patterns
import review
from turingtrap import STREAM, parse, query, stamp, state, set_state, visits, writing

AI = os.environ.get("REVIEW_AI_URL", "http://gridtie.gridtie:8080/v1")
MODEL = os.environ.get("REVIEW_MODEL", "turingtrap-review")
POSTING = os.environ.get("TURINGTRAP_ISSUES", "off") == "on"
GITHUB = os.environ.get("GITHUB_API_URL", "https://api.github.com")
REPO = os.environ.get("TURINGTRAP_REPO", "")
NEW_A_DAY = 3
# A session that stopped reporting without an end is over: none may last longer than 4 hours.
LONGEST = timedelta(hours=5)
KEEP = ("command", "pivot", "auth_attempt", "password_prompt", "download", "upload", "unknown_command", "generated",
        "honeypot_check", "forward_request", "session_end")
RANK = {"high": 0, "medium": 1, "low": 2}


def history(sessions: dict[str, datetime]) -> dict[str, list[dict]]:
    """Everything logged in these sessions, {session: events}, in order."""
    out = defaultdict(list)
    ids = sorted(sessions)
    for i in range(0, len(ids), 25):
        some = ids[i:i + 25]
        since = min(sessions[s] for s in some) - timedelta(minutes=5)
        until = max(sessions[s] for s in some) + LONGEST
        for e in query(f'_time:[{stamp(since)}, {stamp(until)}] {STREAM} type:in({",".join(KEEP)}) session:in({",".join(some)})'):
            out[e["session"]].append(e)
    for events in out.values():
        events.sort(key=lambda e: (int(float(e.get("t_ms") or 0)), e["_time"]))
    return out


def updates(begin: str) -> list[datetime]:
    """When the honeypot was updated: when each build first reported. It was also updated just before the reviewer began."""
    start = datetime.fromisoformat(begin)
    first = query(f"_time:[{stamp(start)}, {stamp(datetime.now(timezone.utc))}] {STREAM} sensor_version:* | stats by (sensor_version) min(_time) at")
    return [start] + sorted(parse(b["at"]) for b in first)[1:]


def server_names() -> tuple[str, ...]:
    """What the honeypot calls itself. This repository is public, so the name is read from its logs."""
    names = {n["host.name"] for n in query(f"_time:2d {STREAM} | stats by (host.name) count() n") if n.get("host.name")}
    if not names:
        raise RuntimeError("the server's name is unknown, so it could not be kept from the model")
    return tuple(sorted(names, key=len, reverse=True))


def sighted(cur, gap: int, visit: dict, note: str | None = None) -> None:
    cur.execute("INSERT INTO gap_sightings (gap_id, session, src_ip, at, note) VALUES (%s, %s, %s, %s, %s) "
                "ON CONFLICT (gap_id, session) DO UPDATE SET note = coalesce(gap_sightings.note, excluded.note)",
                (gap, visit["session"], visit["ip"], visit["at"], note))


def add_gap(cur, g: dict, events: list[dict], session: str) -> int:
    ran = review.steps(events)[g["command"] - 1]
    cur.execute("INSERT INTO gaps (key, kind, serious, title, fact, why, change, test, line, output, session, command) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (key) DO UPDATE SET key = excluded.key RETURNING id",
                (g.get("key"), g["kind"], g["serious"], g["title"], g["fact"], g.get("why", ""), g.get("change", ""), g.get("test", ""),
                 review.cut(ran["line"], 4000), review.cut(ran["output"] or "", 4000), session, g["command"]))
    return cur.fetchone()[0]


@dg.asset(group_name="turingtrap", deps=[visits],
          description="Gaps that code can prove: valid scripts refused, files every server has, changing answers. "
                      "Looks at open sessions too.")
def proven_gaps(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    now = datetime.now(timezone.utc)
    with writing() as conn, conn, conn.cursor() as cur:
        begin = state(cur, "review_from")
        if begin is None:
            # What was there before the reviewer is left alone.
            begin = os.environ.get("REVIEW_FROM") or now.isoformat()
            set_state(cur, "review_from", begin)
        cur.execute("SELECT v.session::text, host(v.src_ip), v.started_at, v.ended_at IS NOT NULL OR v.started_at < %s, v.commands "
                    "FROM visits v LEFT JOIN reviews r USING (session) WHERE v.commands > 0 AND v.started_at >= %s "
                    "AND (r.session IS NULL OR NOT r.ended AND (v.commands > r.commands OR v.ended_at IS NOT NULL OR v.started_at < %s)) "
                    "ORDER BY v.started_at LIMIT 300", (now - LONGEST, begin, now - LONGEST))
        todo = [dict(zip(("session", "ip", "at", "ended", "commands"), x)) for x in cur]
        if not todo:
            return dg.MaterializeResult(metadata={"sessions": 0})
        events = history({v["session"]: v["at"] for v in todo})
        # The answers that may be compared: those since the last update.
        renewed = updates(begin)[-1]
        # Each fake server has its own answers, so only the same server's are compared.
        cur.execute("SELECT DISTINCT v.persona, c.line, e.data->>'output' FROM commands c JOIN events e USING (session) JOIN visits v USING (session) "
                    "WHERE e.type = 'command' AND e.data->>'line' = c.line AND e.at > %s AND split_part(c.line, ' ', 1) = ANY(%s)",
                    (renewed, list(review.STEADY)))
        answers = defaultdict(lambda: defaultdict(set))
        for persona, line, said in cur:
            answers[persona][line].add(review.same(said))
        cur.execute("SELECT session::text, persona FROM visits WHERE session::text = ANY(%s)", ([v["session"] for v in todo],))
        servers = dict(cur.fetchall())
        found = 0
        for v in todo:
            mine = events.get(v["session"], [])
            if not mine:
                continue
            # After a hop to another server, its answers are another server's.
            hopped = any(e["type"] == "pivot" for e in mine)
            steady = answers.get(servers.get(v["session"]), {}) if v["at"] > renewed and not hopped else {}
            for g in review.leads(mine, steady):
                sighted(cur, add_gap(cur, g, mine, v["session"]), v)
                found += 1
            cur.execute("INSERT INTO reviews (session, commands, ended, same) VALUES (%s, %s, %s, %s) ON CONFLICT (session) DO UPDATE "
                        "SET commands = excluded.commands, ended = excluded.ended, same = excluded.same, at = now()",
                        (v["session"], v["commands"], v["ended"], review.same_session(mine)))
    context.log.info("%d sessions, %d signs of a gap", len(todo), found)
    return dg.MaterializeResult(metadata={"sessions": len(todo), "signs": found})


def known_gaps(cur) -> list[dict]:
    """Not the wishes of only a few visitors."""
    cur.execute("SELECT g.*, count(s.session) AS visits, count(DISTINCT s.src_ip) AS addresses, min(s.at) AS first, max(s.at) AS last "
                "FROM gaps g JOIN gap_sightings s ON s.gap_id = g.id GROUP BY g.id "
                "HAVING g.key IS NULL OR g.key NOT LIKE 'wanted %%' OR count(DISTINCT s.src_ip) >= %s ORDER BY g.id", (review.WANTED_BY,))
    names = [c.name for c in cur.description]
    return [{**dict(zip(names, x)), "proven": x[names.index("key")] is not None} for x in cur.fetchall()]


def waiting(cur) -> dict[str, list[dict]]:
    """Finished visits the AI has not seen, those that went alike together."""
    cur.execute("SELECT r.session::text, host(v.src_ip), v.started_at, r.same, c.name FROM reviews r JOIN visits v USING (session) "
                "LEFT JOIN campaign_members m ON m.src_ip = v.src_ip LEFT JOIN campaigns c ON c.id = m.campaign_id AND c.active "
                "WHERE r.ended AND NOT r.daily ORDER BY v.started_at, r.session LIMIT 500")
    alike = defaultdict(list)
    for session, ip, at, same, group in cur:
        if not any(v["session"] == session for v in alike[same]):
            alike[same].append({"session": session, "ip": ip, "at": at, "group": group})
    return dict(alike)


def count_repeats(cur, alike: dict[str, list[dict]]) -> set[str]:
    """What went exactly like an earlier visit adds to that one's gaps, unless the server changed in between."""
    cur.execute("SELECT DISTINCT same FROM reviews WHERE daily AND same = ANY(%s)", (list(alike),))
    seen = {s for (s,) in cur}
    for same in seen:
        cur.execute("SELECT DISTINCT s.gap_id FROM gap_sightings s JOIN reviews r USING (session) JOIN gaps g ON g.id = s.gap_id "
                    "WHERE r.daily AND r.same = %s AND g.key IS NULL", (same,))
        for (gap,) in cur.fetchall():
            for v in alike[same]:
                sighted(cur, gap, v)
        looked_at(cur, alike[same])
    return seen


def looked_at(cur, seen: list[dict]) -> None:
    cur.execute("UPDATE reviews SET daily = true WHERE session = ANY(%s::uuid[])", ([v["session"] for v in seen],))


@dg.asset(group_name="turingtrap_review", deps=[proven_gaps],
          description="Shows a strong model the day's different sessions, without passwords or addresses, and keeps what it finds.")
def daily_review(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    with writing() as conn, conn, conn.cursor() as cur:
        alike, begin = waiting(cur), state(cur, "review_from")
        seen = count_repeats(cur, alike)
    fresh = [v for same, v in alike.items() if same not in seen]
    if not fresh:
        return dg.MaterializeResult(metadata={"sessions": sum(map(len, alike.values())), "different": 0, "cost in dollars": 0.0})
    events = history({v[0]["session"]: v[0]["at"] for v in fresh})
    groups = [{"visits": v, "session": v[0]["session"], "events": events[v[0]["session"]], "ended": True}
              for v in fresh if events.get(v[0]["session"])]
    clean = review.Cleaner(server_names())
    renewed = [f"{t:%b %d %H:%M}" for t in updates(begin)]
    kept, dropped, said, cost, size = [], [], [], 0.0, 0
    for text, part in review.days(groups, clean):
        with writing() as conn, conn, conn.cursor() as cur:
            gaps = known_gaps(cur)
        told = [{"id": g["id"], "title": clean.clean(g["title"]), "fact": clean.clean(g["fact"]),
                 "status": f"fixed {g['closed_at']:%b %d %H:%M}" if g["status"] == "fixed" and g["closed_at"] else g["status"]} for g in gaps]
        # Not while holding the database: this takes minutes, and the sync goes on.
        try:
            answer = review.ask(AI, MODEL, text, told, renewed)
        except review.NoAnswer as e:
            # Asking again tomorrow would cost the same and end the same; what code proved is kept.
            context.log.warning("no answer about %d sessions: %s", len(part), e)
            answer = {"summary": f"No answer: {e}", "findings": [], "cost": e.cost}
        cost += answer["cost"] or 0
        size += len(text)
        said.append(review.plain(answer["summary"], 800))
        good, bad = review.check(answer, part, gaps, clean)
        dropped += bad
        # Each part is saved as soon as it is paid for.
        with writing() as conn, conn, conn.cursor() as cur:
            for f in good:
                group = f["group"]
                gap = f["gap"] or add_gap(cur, f, group["events"], group["session"])
                for n, v in enumerate(group["visits"]):
                    sighted(cur, gap, v, f["why"] if f["match"] == "expand" and n == 0 else None)
                kept.append(f"- {f['match']} (gap {gap}): {f['title']}")
            looked_at(cur, [v for g in part for v in g["visits"]])
    return dg.MaterializeResult(metadata={
        "sessions": sum(map(len, alike.values())), "different": len(groups), "seen before": len(seen), "characters": size, "cost in dollars": round(cost, 4),
        "summary": dg.MetadataValue.md("\n\n".join(said)), "found": dg.MetadataValue.md("\n".join(kept) or "Nothing."),
        "dropped": dg.MetadataValue.md("\n".join(f"- {d}" for d in dropped) or "Nothing.")})


class GitHub:
    """Issues of one repository, which is all its token can do."""

    def __init__(self):
        self.http = requests.Session()
        self.http.headers.update({"Authorization": f"Bearer {os.environ['TURINGTRAP_GITHUB_TOKEN']}", "Accept": "application/vnd.github+json",
                                  "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "issue-reviewer"})

    def call(self, method: str, path: str, **data):
        r = self.http.request(method, f"{GITHUB}/repos/{REPO}/issues{path}", json=data or None, timeout=30)
        r.raise_for_status()
        return r.json()


def recurred(gap: dict, renewed: list[datetime]) -> bool:
    """Seen again after it was closed as fixed and the honeypot was updated since."""
    installed = [t for t in renewed if t > gap["closed_at"]]
    return bool(installed) and gap["last"] > installed[0]


def plan(gaps: list[dict], renewed: list[datetime], room: int) -> list[tuple[str, dict]]:
    """What to do about each gap: open, reopen or update. New ones wait their turn, worst first."""
    out = []
    for g in gaps:
        if g["issue"] and g["status"] == "fixed" and g["closed_at"] and recurred(g, renewed):
            out.append(("reopen", g))
        elif g["issue"] and g["posted"] != patterns.digest(review.section(g)):
            out.append(("update", g))
    waiting = sorted((g for g in gaps if not g["issue"] and g["status"] == "open"),
                     key=lambda g: (RANK[g["serious"]], not g["proven"], -g["addresses"], g["id"]))
    return out + [("open", g) for g in waiting[:max(room, 0)]] + [("wait", g) for g in waiting[max(room, 0):]]


@dg.asset(group_name="turingtrap_review", deps=[daily_review],
          description="One GitHub issue for each gap: opens, counts, comments and reopens. While posting is off it only shows what it would do.")
def issues(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    github = GitHub() if POSTING else None
    with writing() as conn:
        with conn, conn.cursor() as cur:
            if github:
                cur.execute("SELECT id, issue FROM gaps WHERE issue IS NOT NULL")
                for gap, number in cur.fetchall():
                    now = github.call("GET", f"/{number}")
                    status = "open" if now["state"] == "open" else "not planned" if now.get("state_reason") in ("not_planned", "duplicate") else "fixed"
                    cur.execute("UPDATE gaps SET status = %s, closed_at = %s WHERE id = %s", (status, now["closed_at"], gap))
            gaps = known_gaps(cur)
            cur.execute("SELECT count(*) FROM gaps WHERE issue IS NOT NULL AND (posted_at AT TIME ZONE 'America/Chicago')::date = "
                        "(now() AT TIME ZONE 'America/Chicago')::date")
            room = NEW_A_DAY - cur.fetchone()[0]
            cur.execute("SELECT gap_id, session::text, note FROM gap_sightings WHERE note IS NOT NULL AND NOT noted ORDER BY at")
            notes = defaultdict(list)
            for gap, session, note in cur:
                notes[gap].append((session, note))
            begin = state(cur, "review_from")
        renewed = updates(begin)
        steps = plan(gaps, renewed, room)
        shown = []
        for what, g in steps:
            body, number = review.section(g), g["issue"]
            shown.append(f"## {what}{f' #{number}' if number else ''}: {g['title']}\n\n{body}")
            if not github or what == "wait":
                continue
            # Each issue is saved on its own, so that a failure doesn't open one twice.
            with conn, conn.cursor() as cur:
                if what == "open":
                    mark = f"<!-- turingtrap-gap:{g['id']} -->"
                    # One that was opened but not saved is taken over.
                    recent = github.call("GET", "?state=all&per_page=100&sort=created&direction=desc")
                    made = next((i for i in recent if mark in (i.get("body") or "")), None) or \
                        github.call("POST", "", title=g["title"], body=f"{body}\n\n{mark}")
                    cur.execute("UPDATE gaps SET issue = %s, posted_at = now(), posted = %s WHERE id = %s",
                                (made["number"], patterns.digest(body), g["id"]))
                    number = made["number"]
                else:
                    now = github.call("GET", f"/{number}")
                    change = {"body": review.merged(now.get("body") or "", g)}
                    if what == "reopen":
                        change["state"] = "open"
                        github.call("POST", f"/{number}/comments", body=f"Seen again on {g['last']:%b %d %H:%M} UTC, after this was closed as fixed.")
                    github.call("PATCH", f"/{number}", **change)
                    cur.execute("UPDATE gaps SET posted = %s, status = CASE WHEN %s THEN 'open' ELSE status END WHERE id = %s",
                                (patterns.digest(body), what == "reopen", g["id"]))
        for g in gaps:
            for session, note in notes[g["id"]]:
                shown.append(f"## comment{f' on #' + str(g['issue']) if g['issue'] else ''}: {g['title']}\n\n{note}")
                if not github:
                    continue
                with conn, conn.cursor() as cur:
                    cur.execute("SELECT issue, status FROM gaps WHERE id = %s", (g["id"],))
                    number, status = cur.fetchone()
                    if number and status != "not planned":
                        github.call("POST", f"/{number}/comments", body=f"New in session `{session}`:\n\n{note}")
                        cur.execute("UPDATE gap_sightings SET noted = true WHERE gap_id = %s AND session = %s", (g["id"], session))
    counts = {k: sum(w == k for w, _ in steps) for k in ("open", "update", "reopen", "wait")}
    context.log.info("%s: %s", "posted" if github else "posting is off, would do", counts)
    return dg.MaterializeResult(metadata={**counts, "posting": "on" if github else "off",
                                          "issues": dg.MetadataValue.md("\n\n---\n\n".join(shown)[:60_000] or "Nothing to do.")})


daily = dg.define_asset_job("turingtrap_review", selection=dg.AssetSelection.groups("turingtrap_review"), executor_def=dg.in_process_executor,
                            description="The daily look at what visitors noticed. Costs a little each time.")

every_morning = dg.ScheduleDefinition(job=daily, cron_schedule="0 7 * * *", execution_timezone="America/Chicago",
                                      default_status=dg.DefaultScheduleStatus.RUNNING)

defs = dg.Definitions(assets=[proven_gaps, daily_review, issues], jobs=[daily], schedules=[every_morning])
