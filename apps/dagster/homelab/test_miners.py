from datetime import datetime, timezone

import miners

W = "4" + "A" * 94


def test_pools_come_from_the_hosts_seen():
    assert miners.pools_for(["gulf.moneroocean.stream:10128"]) == ("moneroocean",)
    assert miners.pools_for(["POOL.SupportXMR.com:3333", "auto.c3pool.org:19999"]) == ("supportxmr", "c3pool")
    # A pool not listed, or none: the usual public ones, never the host typed.
    assert miners.pools_for(["evil.example.net:3333"]) == miners.DEFAULT
    assert miners.pools_for([]) == miners.DEFAULT
    assert miners.pools_for(["notsupportxmr.com:80"]) == miners.DEFAULT


def test_only_well_formed_monero_wallets_are_asked_about():
    assert miners.MONERO.match(W)
    assert not miners.MONERO.match(W + "/../../x")
    assert not miners.MONERO.match("4" + "0" * 94)
    assert not miners.MONERO.match("x")


def test_a_pool_reply_becomes_stats():
    st = miners.parse({"hash": 1234.5, "lastHash": 1798000000, "totalHashes": 99, "amtPaid": 1_500_000_000_000,
                       "amtDue": 250_000_000_000, "txnCount": 3})
    assert st["paid_xmr"] == 1.5 and st["due_xmr"] == 0.25 and st["payments"] == 3
    assert st["last_share"] == datetime.fromtimestamp(1798000000, timezone.utc)
    assert miners.parse({"hash": 0, "lastHash": 0, "totalHashes": 0, "amtPaid": 0, "amtDue": 0}) is None


def test_every_request_goes_through_the_proxy():
    s = miners.tor()
    assert s.trust_env is False
    assert s.proxies["https"] == miners.PROXY
    assert all(url.startswith("https://") for _, url in miners.POOLS.values())
    assert miners.PRICE.startswith("https://")


def test_a_record_names_the_worth_when_the_price_is_known():
    at = datetime(2026, 12, 23, tzinfo=timezone.utc)
    r = miners.record((W, "supportxmr", 900.0, 1.0, 0.5, 2, None, 200.0, at))
    assert r["usd"] == 300.0 and r["type"] == "wallet_stats" and r["last_share"] == ""
    assert miners.record((W, "supportxmr", 900.0, 1.0, 0.5, 2, None, None, at))["usd"] == ""
