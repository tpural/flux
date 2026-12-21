"""Who runs each attacker's network: its ASN and owner, from DB-IP's free database, and a rough type
(cloud, hosting, mobile, ISP).

    asn_ranges (from download.db-ip.com when a new month's file is out) -> networks (after visits) -> network_records

They are part of the sync, like the campaigns.

IP to ASN data by DB-IP (https://db-ip.com), CC BY 4.0. Addresses are looked up here, in Postgres:
none is sent anywhere. The type is a guess from the owner; correct one in asn_kinds:

    INSERT INTO asn_kinds (asn, kind, note) VALUES (198364, 'Hosting', 'rents servers') ON CONFLICT (asn) DO UPDATE SET kind = excluded.kind;
"""

import gzip
import io
import json
import re
from datetime import datetime, timedelta, timezone

import dagster as dg
import requests

from turingtrap import LOGS, set_state, state, visits, writing

SOURCE = "https://download.db-ip.com/free/dbip-asn-lite-{month}.csv.gz"
KINDS = ("VPN or Tor", "Cloud", "Hosting", "Mobile", "ISP or other", "Unknown")
# Raise when the rules below change: every address is looked up again.
RULES = 2

# The big clouds: anyone can rent a server there for an hour.
CLOUD = {
    16509, 14618, 8987,                # Amazon
    15169, 396982, 19527, 43515,       # Google
    8075, 8068, 8069,                  # Microsoft
    31898, 7160,                       # Oracle
    45102, 37963, 24429,               # Alibaba
    132203, 45090, 133478,             # Tencent
    136907, 55990,                     # Huawei
    36351,                             # IBM
}
# Networks of VPN services and Tor exit relays: whoever is behind them is hidden.
# Others by name, or add them to asn_kinds.
VPN = {
    39351,                             # 31173 Services AB: Mullvad VPN
    215125,                            # Church of Cyberology: Tor exit relays
}
VPN_NAME = re.compile(r"(?i)\bvpn\b|\bproxy\b|\btor\b|anonym|privacy")
# Hosting companies whose names don't say so. The first three rent the servers seen attacking most.
HOSTING = {
    47890, 48090, 198364,              # Unmanaged Ltd, Techoff (DMZHOST), Banatsync
    14061, 63949, 20473, 16276, 24940, 213230, 12876, 51167, 40021, 135377, 47583, 197540,
    8560, 60781, 16265, 9009, 36007, 62240, 212238, 49505, 57523, 44477, 210644, 50673, 64425,
}
HOSTED = re.compile(r"(?i)host|server|cloud|data ?cent(?:er|re)|datacenter|\bvps\b|\bvds\b|dedicated|colo(?:cation)?\b|\bidc\b|compute")
MOBILE = re.compile(r"(?i)mobile|wireless|cellular|\bjio\b|telkomsel|airtel|\blte\b")
# Postgres keeps this many rows from the file at least, or the download was cut short.
FEWEST = 200_000


def kind(asn: int | None, owner: str | None, fixed: dict[int, str]) -> str:
    """A rough type of network, from what is known of its owner."""
    if asn is None:
        return "Unknown"
    if asn in fixed:
        return fixed[asn]
    if asn in VPN or VPN_NAME.search(owner or ""):
        return "VPN or Tor"
    if asn in CLOUD:
        return "Cloud"
    if asn in HOSTING or HOSTED.search(owner or ""):
        return "Hosting"
    if MOBILE.search(owner or ""):
        return "Mobile"
    return "ISP or other"


def months(now: datetime) -> list[str]:
    """This month's file, or last month's while the new one isn't out."""
    return [now.strftime("%Y-%m"), (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m")]


def fetch(have: str | None, now: datetime) -> tuple[str, bytes] | None:
    """The newest file, unless it is the one loaded already."""
    for month in months(now):
        if month == have:
            return None
        r = requests.get(SOURCE.format(month=month), timeout=(10, 300))
        if r.status_code == 404:
            continue
        r.raise_for_status()
        return month, r.content
    raise RuntimeError("DB-IP has no ASN file for this month or the last")


@dg.asset(group_name="turingtrap", description="Which network each address range belongs to (DB-IP's free ASN file). "
                                                "Downloaded again only when a new month's file is out.")
def asn_ranges(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    with writing() as conn, conn, conn.cursor() as cur:
        have = state(cur, "asn_month")
    try:
        got = fetch(have, datetime.now(timezone.utc))
    except (requests.RequestException, RuntimeError) as e:
        if not have:
            raise
        # Last month's file still says who owns what.
        context.log.warning("kept the %s file: %s", have, e)
        return dg.MaterializeResult(metadata={"month": have, "updated": False})
    if got is None:
        return dg.MaterializeResult(metadata={"month": have, "updated": False})
    month, data = got
    with writing() as conn, conn, conn.cursor() as cur:
        cur.execute("CREATE TEMP TABLE fresh (LIKE asn_ranges) ON COMMIT DROP")
        # The file is exactly first, last, ASN, owner.
        text = io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(data)), encoding="utf-8")
        cur.copy_expert("COPY fresh (first, last, asn, owner) FROM STDIN WITH (FORMAT csv)", text)
        cur.execute("SELECT count(*) FROM fresh")
        rows = cur.fetchone()[0]
        if rows < FEWEST:
            raise RuntimeError(f"the {month} file has only {rows} ranges")
        cur.execute("TRUNCATE asn_ranges")
        cur.execute("INSERT INTO asn_ranges SELECT * FROM fresh")
        set_state(cur, "asn_month", month)
    context.log.info("loaded %d ranges from DB-IP's %s file", rows, month)
    return dg.MaterializeResult(metadata={"month": month, "updated": True, "ranges": rows})


@dg.asset(group_name="turingtrap", deps=[visits, asn_ranges],
          description="The network of every address that visited: ASN, owner and a rough type.")
def networks(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    with writing() as conn, conn, conn.cursor() as cur:
        month = state(cur, "asn_month")
        if not month:
            context.log.warning("no ASN data yet")
            return dg.MaterializeResult(metadata={"looked up": 0})
        # Which file and which rules an address was looked up with.
        month = f"{month} rules {RULES}"
        cur.execute("SELECT asn, kind FROM asn_kinds")
        fixed = dict(cur.fetchall())
        # New addresses, those looked up in an older file, and all of them after a correction.
        cur.execute("SELECT DISTINCT v.src_ip::text FROM visits v LEFT JOIN networks n USING (src_ip) "
                    "WHERE n.src_ip IS NULL OR n.source <> %s OR n.at < (SELECT max(changed) FROM asn_kinds)", (month,))
        todo = [ip for (ip,) in cur]
        if not todo:
            return dg.MaterializeResult(metadata={"looked up": 0})
        cur.execute("SELECT v.ip::text, r.asn, r.owner FROM unnest(%s::inet[]) v (ip) LEFT JOIN LATERAL "
                    "(SELECT asn, owner, last FROM asn_ranges WHERE first <= v.ip ORDER BY first DESC LIMIT 1) r "
                    "ON r.last >= v.ip", (todo,))
        found = [(ip, asn, owner, kind(asn, owner, fixed), month) for ip, asn, owner in cur]
        cur.executemany("INSERT INTO networks (src_ip, asn, owner, kind, source) VALUES (%s, %s, %s, %s, %s) "
                        "ON CONFLICT (src_ip) DO UPDATE SET asn = excluded.asn, owner = excluded.owner, "
                        "kind = excluded.kind, source = excluded.source, at = now()", found)
    counts = {k: sum(f[3] == k for f in found) for k in KINDS}
    context.log.info("looked up %d addresses: %s", len(found), counts)
    return dg.MaterializeResult(metadata={"looked up": len(found), **counts})


def record(ip: str, asn: int | None, owner: str | None, kind_: str) -> dict:
    name = f"AS{asn} {owner}" if asn else "Unknown"
    return {"type": "network", "_msg": f"{ip} is in {name} ({kind_})", "address": ip,
            "asn": asn or "", "network": owner or "Unknown", "network_type": kind_}


@dg.asset(group_name="turingtrap", deps=[networks],
          description="The networks as log records, for the TuringTrap page: those of new visits, and once a day all "
                      "the page lists, since logs are kept 30 days.")
def network_records(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    now = datetime.now(timezone.utc)
    with writing() as conn, conn, conn.cursor() as cur:
        last = state(cur, "networks_posted")
        everything = not last or last[:10] != now.date().isoformat()
        # The page joins a record to an address only within the time range it shows, so every visit
        # gets one soon after. Once a day, every address the page lists: who got in lately and every
        # member of a group.
        since = last or "-infinity"
        cur.execute("SELECT host(n.src_ip), n.asn, n.owner, n.kind FROM networks n WHERE n.at > %s::timestamptz "
                    "OR n.src_ip IN (SELECT src_ip FROM visits WHERE started_at > %s::timestamptz - interval '15 minutes') "
                    "OR (%s AND (n.src_ip IN (SELECT src_ip FROM visits WHERE logged_in AND started_at > now() - interval '31 days') "
                    "OR n.src_ip IN (SELECT m.src_ip FROM campaign_members m JOIN campaigns c ON c.id = m.campaign_id WHERE c.active)))",
                    (since, since, everything))
        rows = [record(*r) for r in cur]
        if rows:
            common = {"_time": now.isoformat(), "run": context.run_id, "service.name": "turingtrap", "source": "dagster"}
            body = "\n".join(json.dumps({k: str(v) for k, v in {**r, **common}.items()}) for r in rows)
            r = requests.post(f"{LOGS}/insert/jsonline", params={"_stream_fields": "service.name,source"},
                              data=body.encode(), headers={"Content-Type": "application/stream+json"}, timeout=30)
            r.raise_for_status()
        set_state(cur, "networks_posted", now.isoformat())
    return dg.MaterializeResult(metadata={"records": len(rows), "all": everything})


defs = dg.Definitions(assets=[asn_ranges, networks, network_records])
