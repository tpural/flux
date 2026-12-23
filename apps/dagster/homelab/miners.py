"""What the miners started in the honeypot earn: each wallet's hashrate and payouts, as the public pool it
mines on reports them. Once a day.

    miner_wallets (from the honeypot's mining events) -> wallet_stats (asked of the pools) -> wallet_records

Every request leaves through the Tor client in the tor-proxy namespace, so a pool sees a Tor exit and not
the home address; without it nothing is sent. Only the well-known public pools below are asked, at their
published stats addresses: never a host an attacker typed. Monero hides balances on its chain, so a
wallet on a private pool or proxy shows its activity only.
"""

import json
import os
import re
import time
from datetime import datetime, timezone

import dagster as dg
import requests

from turingtrap import LOGS, query, writing

PROXY = os.environ.get("TOR_PROXY_URL", "http://tor-proxy.tor-proxy:9080")
# 1 XMR in its smallest unit, which the pools count in.
PICO = 10**12
MONERO = re.compile(r"^[48][1-9A-HJ-NP-Za-km-z]{94}(?:[1-9A-HJ-NP-Za-km-z]{11})?$")
# Pools built on nodejs-pool share one stats format. name: (the pool's host names, stats address)
POOLS = {
    "supportxmr": (("supportxmr.com",), "https://supportxmr.com/api/miner/{wallet}/stats"),
    "moneroocean": (("moneroocean.stream",), "https://api.moneroocean.stream/miner/{wallet}/stats"),
    "c3pool": (("c3pool.org", "c3pool.com"), "https://api.c3pool.org/miner/{wallet}/stats"),
}
# Asked when the miner's pool isn't known (a setup script given only a wallet) or isn't one of these.
DEFAULT = ("supportxmr", "moneroocean", "c3pool")
PRICE = "https://api.coingecko.com/api/v3/simple/price?ids=monero&vs_currencies=usd"
# Between requests, to be a polite visitor.
PAUSE = 3
TIMEOUT = (30, 60)
TEST = "-src_ip:in(service.name:=turingtrap test:=true | fields src_ip)"


def pools_for(seen: list[str]) -> tuple[str, ...]:
    """The pools to ask about a wallet seen with these pool hosts."""
    named = []
    for host in seen:
        host = host.split(":")[0].lower()
        for name, (domains, _) in POOLS.items():
            if any(host == d or host.endswith("." + d) for d in domains) and name not in named:
                named.append(name)
    return tuple(named) or DEFAULT


def parse(body: dict) -> dict | None:
    """Stats from a nodejs-pool reply, or None when the pool has never seen the wallet."""
    paid, due = int(body.get("amtPaid") or 0), int(body.get("amtDue") or 0)
    hashes, last = int(body.get("totalHashes") or 0), int(body.get("lastHash") or 0)
    if not (paid or due or hashes or last):
        return None
    return {"hashrate": float(body.get("hash") or 0), "paid_xmr": paid / PICO, "due_xmr": due / PICO,
            "payments": int(body.get("txnCount") or 0),
            "last_share": datetime.fromtimestamp(last, timezone.utc) if last else None}


def tor() -> requests.Session:
    s = requests.Session()
    # Only the proxy: nothing from the environment may send a request another way.
    s.trust_env = False
    s.proxies = {"https": PROXY, "http": "http://0.0.0.0:9"}
    s.headers["User-Agent"] = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0"
    return s


def ask(s: requests.Session, url: str) -> dict:
    r = s.get(url, timeout=TIMEOUT)
    r.raise_for_status()
    return r.json()


@dg.asset(group_name="miners", description="Every wallet a miner in the honeypot was set to pay, and the pools seen "
                                            "with it. Kept here, as logs last 30 days.")
def miner_wallets(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    rows = list(query(f'{{service.name="turingtrap"}} type:=mining wallet:* {TEST} _time:31d '
                      "| stats by (wallet) uniq_values(coin) coins, uniq_values(pool) pools, uniq_values(src_ip) addresses, "
                      "min(_time) first, max(_time) last"))
    with writing() as conn, conn, conn.cursor() as cur:
        for r in rows:
            cur.execute(
                "INSERT INTO miner_wallets (wallet, coin, pools, addresses, first_seen, last_seen) "
                "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (wallet) DO UPDATE SET "
                "coin = excluded.coin, "
                "pools = ARRAY(SELECT DISTINCT unnest(miner_wallets.pools || excluded.pools)), "
                "addresses = ARRAY(SELECT DISTINCT unnest(miner_wallets.addresses || excluded.addresses)), "
                "first_seen = least(miner_wallets.first_seen, excluded.first_seen), "
                "last_seen = greatest(miner_wallets.last_seen, excluded.last_seen)",
                (r["wallet"], (json.loads(r["coins"] or "[]") or [""])[0], json.loads(r["pools"] or "[]"),
                 json.loads(r["addresses"] or "[]"), r["first"], r["last"]))
    return dg.MaterializeResult(metadata={"wallets": len(rows)})


@dg.asset(group_name="miners", deps=[miner_wallets],
          description="Each Monero wallet's hashrate and payouts, asked of public pools through Tor.")
def wallet_stats(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    with writing() as conn, conn, conn.cursor() as cur:
        cur.execute("SELECT wallet, pools FROM miner_wallets WHERE coin = 'monero'")
        wallets = [(w, p) for w, p in cur if MONERO.match(w)]
    s = tor()
    found, failed = [], 0
    for wallet, seen in wallets:
        for name in pools_for(seen):
            time.sleep(PAUSE)
            try:
                stats = parse(ask(s, POOLS[name][1].format(wallet=wallet)))
            except (requests.RequestException, ValueError) as e:
                failed += 1
                context.log.warning("%s didn't answer about a wallet: %s", name, type(e).__name__)
                continue
            if stats:
                found.append((wallet, name, stats))
    usd = None
    try:
        time.sleep(PAUSE)
        usd = float(ask(s, PRICE)["monero"]["usd"])
    except (requests.RequestException, ValueError, KeyError) as e:
        context.log.info("no XMR price today: %s", type(e).__name__)
    with writing() as conn, conn, conn.cursor() as cur:
        for wallet, name, st in found:
            cur.execute("INSERT INTO wallet_stats (wallet, pool, hashrate, paid_xmr, due_xmr, payments, last_share, usd_per_xmr) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                        (wallet, name, st["hashrate"], st["paid_xmr"], st["due_xmr"], st["payments"], st["last_share"], usd))
    if wallets and failed and not found:
        raise RuntimeError(f"no pool answered ({failed} tries): is the Tor client up?")
    return dg.MaterializeResult(metadata={"wallets": len(wallets), "found": len(found), "failed": failed,
                                          "usd_per_xmr": usd or 0.0})


def record(r: tuple) -> dict:
    wallet, pool, hashrate, paid, due, payments, last_share, usd, at = r
    worth = (paid + due) * usd if usd else None
    msg = f"wallet {wallet[:8]}… on {pool}: paid {paid:.4f} XMR, due {due:.4f}, {hashrate:.0f} H/s"
    return {"type": "wallet_stats", "_msg": msg, "wallet": wallet, "pool": pool, "hashrate": round(hashrate),
            "paid_xmr": round(paid, 6), "due_xmr": round(due, 6), "payments": payments,
            "last_share": last_share.isoformat() if last_share else "", "usd": round(worth, 2) if worth is not None else "",
            "checked": at.isoformat()}


@dg.asset(group_name="miners", deps=[wallet_stats],
          description="The newest stats of every wallet as log records, for the TuringTrap page.")
def wallet_records(context: dg.AssetExecutionContext) -> dg.MaterializeResult:
    now = datetime.now(timezone.utc)
    with writing() as conn, conn, conn.cursor() as cur:
        cur.execute("SELECT DISTINCT ON (wallet, pool) wallet, pool, hashrate, paid_xmr, due_xmr, payments, last_share, "
                    "usd_per_xmr, at FROM wallet_stats ORDER BY wallet, pool, at DESC")
        rows = [record(r) for r in cur]
    if rows:
        common = {"_time": now.isoformat(), "run": context.run_id, "service.name": "turingtrap", "source": "dagster"}
        body = "\n".join(json.dumps({k: str(v) for k, v in {**r, **common}.items()}) for r in rows)
        r = requests.post(f"{LOGS}/insert/jsonline", params={"_stream_fields": "service.name,source"},
                          data=body.encode(), headers={"Content-Type": "application/stream+json"}, timeout=30)
        r.raise_for_status()
    return dg.MaterializeResult(metadata={"records": len(rows)})


wallets_job = dg.define_asset_job("miner_wallet_stats", selection=dg.AssetSelection.groups("miners"),
                                  executor_def=dg.in_process_executor,
                                  description="Asks public pools, through Tor, what the honeypot's miner wallets earn.")
wallets_daily = dg.ScheduleDefinition(job=wallets_job, cron_schedule="40 5 * * *", execution_timezone="America/Chicago",
                                      default_status=dg.DefaultScheduleStatus.RUNNING)

defs = dg.Definitions(assets=[miner_wallets, wallet_stats, wallet_records], jobs=[wallets_job], schedules=[wallets_daily])
