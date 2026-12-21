"""python -m pytest apps/dagster/homelab"""

from datetime import datetime, timezone

import networks as n


def test_the_type_of_a_network():
    assert n.kind(14061, "DigitalOcean, LLC", {}) == "Hosting"
    assert n.kind(16509, "Amazon.com, Inc.", {}) == "Cloud"
    assert n.kind(64512, "Example Cloud Servers Ltd", {}) == "Hosting"
    assert n.kind(64513, "Example Mobile Telecom", {}) == "Mobile"
    assert n.kind(55836, "Reliance Jio Infocomm Limited", {}) == "Mobile"
    assert n.kind(4766, "Korea Telecom", {}) == "ISP or other"
    assert n.kind(None, None, {}) == "Unknown"
    # Words inside others are no sign: "colo" is not in "Colombia" as a word, "lte" not in "Alternet".
    assert n.kind(64514, "Alternet Colombia", {}) == "ISP or other"


def test_vpns_and_tor():
    assert n.kind(39351, "31173 Services AB", {}) == "VPN or Tor"
    assert n.kind(215125, "Church of Cyberology", {}) == "VPN or Tor"
    assert n.kind(64515, "Example VPN Ltd", {}) == "VPN or Tor"
    assert n.kind(64516, "Victoria Torres Telecom", {}) == "ISP or other"


def test_a_correction_wins():
    assert n.kind(4766, "Korea Telecom", {4766: "Hosting"}) == "Hosting"
    assert n.kind(16509, "Amazon.com, Inc.", {16509: "ISP or other"}) == "ISP or other"


def test_last_months_file_while_this_months_is_not_out():
    assert n.months(datetime(2027, 1, 1, 3, tzinfo=timezone.utc)) == ["2027-01", "2026-12"]
    assert n.months(datetime(2026, 3, 31, tzinfo=timezone.utc)) == ["2026-03", "2026-02"]


def test_nothing_is_downloaded_again(monkeypatch):
    def no(*a, **k):
        raise AssertionError("downloaded")
    monkeypatch.setattr(n.requests, "get", no)
    assert n.fetch("2026-12", datetime(2026, 12, 20, tzinfo=timezone.utc)) is None


def test_a_record_for_the_page():
    r = n.record("192.0.2.1", 64512, "Example Hosting", "Hosting")
    assert r["type"] == "network" and r["address"] == "192.0.2.1" and r["network_type"] == "Hosting"
    assert n.record("192.0.2.2", None, None, "Unknown")["network"] == "Unknown"
