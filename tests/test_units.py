"""Unit tests for LRecon pure-logic and backend parsers (no network required)."""
import argparse
import asyncio
import base64
import collections
import csv
import ipaddress
import json
import re
import socket
import sys
import tempfile
from pathlib import Path

import httpx
import pytest

import lrecon
from lrecon import (active, enrich, intel, state, backends, sources, report, people, cli,
                    core, dorking, vt, llm, news, dossier)
from lrecon.common import Host, Person, CF_FALLBACK, WEB_PORTS, non_web_ports


# --------------------------------------------------------------------------- #
# Enrichment logic
# --------------------------------------------------------------------------- #
def test_cpe22_to_23_conversion():
    assert enrich._cpe23("cpe:/a:nginx:nginx:1.18.0") == \
        "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
    # already-2.3 passes through untouched
    v = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    assert enrich._cpe23(v) == v


def test_favicon_hash_is_deterministic_int():
    a = enrich._favicon_mmh3(b"favicon-bytes")
    b = enrich._favicon_mmh3(b"favicon-bytes")
    assert a == b and isinstance(a, int)


def test_apply_ipinfo_parses_asn_and_org():
    h = Host("a.target.example")
    enrich.apply_ipinfo(h, {"org": "AS15169 Google LLC", "hostname": "a.target.example",
                            "country": "US"})
    assert h.asn == "AS15169"
    assert h.org == "Google LLC"
    assert h.rdns == "a.target.example"
    assert h.country == "US"
    assert h.ip_asn == {}                        # no ip passed -> per-IP map untouched
    assert h.ip_org == {}


def test_apply_ipinfo_records_per_ip_asn_for_multi_ip_hosts():
    h = Host("a.target.example", ips=["1.2.3.4", "5.6.7.8"])
    enrich.apply_ipinfo(h, {"org": "AS15169 Google LLC"}, "1.2.3.4")
    enrich.apply_ipinfo(h, {"org": "AS13335 Cloudflare"}, "5.6.7.8")
    assert h.ip_asn == {"1.2.3.4": "AS15169", "5.6.7.8": "AS13335"}
    assert h.ip_org == {"1.2.3.4": "Google LLC", "5.6.7.8": "Cloudflare"}
    # Scalar asn+org are paired, first-IP-wins — never an ASN from one IP glued
    # to another IP's org. The per-IP maps above hold the honest breakdown.
    assert h.asn == "AS15169"
    assert h.org == "Google LLC"


def test_apply_ipinfo_records_per_ip_org_without_asn_prefix():
    # org string without a leading "ASxxxxx" token — still worth recording
    # per-IP, just with no ASN to go with it.
    h = Host("a.target.example", ips=["1.2.3.4"])
    enrich.apply_ipinfo(h, {"org": "Some Hosting Co"}, "1.2.3.4")
    assert h.ip_org == {"1.2.3.4": "Some Hosting Co"}
    assert h.ip_asn == {}
    assert h.org == "Some Hosting Co"


def test_apply_ipinfo_scalar_org_not_crossed_with_a_prior_shodan_org():
    # Shodan's apply_ports runs first and sets h.org; ipinfo must not then glue
    # its own ASN onto that unrelated org in the scalar pair. The per-IP ipinfo
    # org is still recorded honestly.
    h = Host("a.target.example", ips=["1.2.3.4"])
    enrich.apply_ports(h, {"org": "A100 US LLC", "ports": []}, "shodan")
    enrich.apply_ipinfo(h, {"org": "AS16509 Amazon.com, Inc."}, "1.2.3.4")
    assert h.asn == "AS16509"
    assert h.ip_org == {"1.2.3.4": "Amazon.com, Inc."}   # per-IP truth is ipinfo's
    # Scalar org keeps Shodan's first-write, but the honest pair is read from the
    # per-IP map by host_asn_orgs (below), not from the scalar.
    assert report.host_asn_orgs(h) == "AS16509 Amazon.com, Inc."


def test_host_asn_orgs_shows_distinct_pairs_for_multi_homed_host():
    h = Host("a.target.example", ips=["1.2.3.4", "5.6.7.8"],
             ip_asn={"1.2.3.4": "AS15169", "5.6.7.8": "AS13335"},
             ip_org={"1.2.3.4": "Google LLC", "5.6.7.8": "Cloudflare"})
    assert report.host_asn_orgs(h) == "AS13335 Cloudflare; AS15169 Google LLC"


def test_host_asn_orgs_collapses_when_all_ips_share_asn():
    h = Host("a.target.example", ips=["54.240.184.31", "54.240.184.18"],
             ip_asn={"54.240.184.31": "AS16509", "54.240.184.18": "AS16509"},
             ip_org={"54.240.184.31": "Amazon.com, Inc.", "54.240.184.18": "Amazon.com, Inc."})
    assert report.host_asn_orgs(h) == "AS16509 Amazon.com, Inc."


def test_host_asn_orgs_falls_back_to_scalar_when_maps_empty():
    h = Host("a.target.example", ips=["1.2.3.4"], asn="AS15169", org="Google LLC")
    assert report.host_asn_orgs(h) == "AS15169 Google LLC"
    assert report.host_asn_orgs(Host("b.target.example")) == "—"   # nothing known


def test_host_abuse_contacts_groups_shared_contacts_and_skips_blanks():
    # Abuse contacts are per-netblock, so hosts on the same network share one —
    # collapse to a map of email -> the ASN/Org label(s) it covers.
    h1 = Host("a.target.example", asn="AS15169", org="Google LLC", abuse="abuse@net.example")
    h2 = Host("b.target.example", asn="AS15169", org="Google LLC", abuse="abuse@net.example")
    h3 = Host("c.target.example", asn="AS13335", org="Cloudflare")          # no abuse
    wc = Host("*.target.example", abuse="ignored@wild.example", wildcard=True)
    out = report.host_abuse_contacts([h1, h2, h3, wc])
    assert out == {"abuse@net.example": {"AS15169 Google LLC"}}             # deduped, wildcard skipped


def test_host_abuse_contacts_empty_without_any_contacts():
    assert report.host_abuse_contacts([Host("a.target.example", asn="AS1", org="X")]) == {}


def test_non_web_ports_filters_out_web_ports():
    assert non_web_ports([80, 443, 8080]) == []
    assert non_web_ports([80, 22, 3389, 443]) == [22, 3389]
    assert non_web_ports([]) == []


def test_non_web_ports_keeps_elasticsearch_flagged():
    # 9200 speaks HTTP but is a database service worth flagging, not a
    # general-purpose web/app-proxy port.
    assert 9200 not in WEB_PORTS
    assert non_web_ports([9200]) == [9200]


async def test_enrich_ipinfo_omits_token_param_when_keyless():
    # IPinfo's /json endpoint works without a token (lower, unauthenticated
    # rate limit) — this is the capability the whole "ASN/org shouldn't be
    # gated behind a configured key" fix relies on.
    async def fake_get(url, timeout=None):
        assert url == "https://ipinfo.io/8.8.8.8/json"
        assert "token" not in url
        return _FakeResp(200, {"org": "AS15169 Google LLC"})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await enrich.enrich_ipinfo(client, "8.8.8.8", None)
    assert out["org"] == "AS15169 Google LLC"


async def test_asn_cymru_parses_origin_and_as_name_keyless(monkeypatch):
    # IPinfo's free tier often omits org/asn; Team Cymru's DNS zone fills it
    # with no key and no HTTP rate limit. origin TXT -> ASN/prefix/country,
    # AS<n> TXT -> the AS name (last | field).
    answers = {
        ("8.8.8.8.origin.asn.cymru.com", "TXT"):
            [_FakeTXTRecord("15169 | 8.8.8.0/24 | US | arin | 1992-12-01")],
        ("AS15169.asn.cymru.com", "TXT"):
            [_FakeTXTRecord("15169 | US | arin | 2000-03-30 | GOOGLE, US")],
    }
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await enrich.asn_cymru("8.8.8.8", None)
    assert out["asn"] == "AS15169"
    assert out["org"] == "GOOGLE, US"
    assert out["country"] == "US"
    # The synthesized "AS#### Name" string feeds apply_ipinfo unchanged.
    h = Host("a.target.example")
    enrich.apply_ipinfo(h, {"org": f"{out['asn']} {out['org']}"}, "8.8.8.8")
    assert h.ip_asn == {"8.8.8.8": "AS15169"}
    assert h.ip_org == {"8.8.8.8": "GOOGLE, US"}


async def test_asn_cymru_takes_first_asn_when_several_and_tolerates_missing_name(monkeypatch):
    # A prefix announced by several ASes lists them space-separated in field 0;
    # take the first. A missing AS-name TXT leaves org None, not an error.
    answers = {
        ("1.1.1.1.origin.asn.cymru.com", "TXT"):
            [_FakeTXTRecord("13335 1234 | 1.1.1.0/24 | US | arin | 2010-01-01")],
    }
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await enrich.asn_cymru("1.1.1.1", None)
    assert out["asn"] == "AS13335"
    assert out["org"] is None


async def test_asn_cymru_returns_empty_on_nxdomain(monkeypatch):
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _FakeDNSResolver({}))
    assert await enrich.asn_cymru("203.0.113.9", None) == {}


def test_synth_asn_org_prefers_cymru_name_then_rdap_then_bare_asn():
    # Cymru has the name -> use it.
    assert enrich.synth_asn_org({"asn": "AS1", "org": "Acme"}, {"org": "RDAP Co"}) == "AS1 Acme"
    # Cymru ASN but no name -> RDAP's name fills the gap, ASN kept (the P2 fix:
    # a bare "AS1" must not lock in and shut RDAP out, nor become the org name).
    out = enrich.synth_asn_org({"asn": "AS1"}, {"org": "RDAP Co"})
    assert out == "AS1 RDAP Co"
    h = Host("a.t.example")
    enrich.apply_ipinfo(h, {"org": out}, "1.2.3.4")
    assert h.ip_asn == {"1.2.3.4": "AS1"} and h.ip_org == {"1.2.3.4": "RDAP Co"}
    # Cymru ASN, no name anywhere -> bare ASN (unavoidable, but honest).
    assert enrich.synth_asn_org({"asn": "AS1"}, {}) == "AS1"
    # No Cymru ASN -> RDAP org alone.
    assert enrich.synth_asn_org({}, {"org": "RDAP Co"}) == "RDAP Co"
    # Nothing from either source.
    assert enrich.synth_asn_org({}, None) is None


async def test_rdap_ip_parses_org_and_abuse_contact_keyless():
    data = {
        "name": "GOOGLE-NET",
        "entities": [
            {"roles": ["registrant"],
             "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                      ["fn", {}, "text", "Google LLC"]]],
             "entities": [
                 {"roles": ["abuse"],
                  "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"],
                                           ["email", {}, "text", "abuse@google.example"]]]}]},
        ],
    }
    client = _FakeEnumClient({"rdap.org/ip/": _FakeResp(200, data)})
    out = await enrich.rdap_ip(client, "8.8.8.8")
    assert out["org"] == "Google LLC"
    assert out["abuse"] == "abuse@google.example"
    assert out["net_name"] == "GOOGLE-NET"


async def test_rdap_ip_falls_back_to_net_name_and_drops_empties():
    data = {"name": "SOME-NETBLOCK", "entities": []}
    client = _FakeEnumClient({"rdap.org/ip/": _FakeResp(200, data)})
    out = await enrich.rdap_ip(client, "203.0.113.5")
    assert out["org"] == "SOME-NETBLOCK"          # no entity org -> net name
    assert "abuse" not in out                      # empty fields are dropped


async def test_rdap_ip_returns_empty_on_non_200():
    client = _FakeEnumClient({"rdap.org/ip/": _FakeResp(404, None)})
    assert await enrich.rdap_ip(client, "203.0.113.5") == {}


_CYMRU_45 = {
    ("20.10.79.45.origin.asn.cymru.com", "TXT"): "63949 | 45.79.0.0/19 | US | arin | 2015-01-01",
    ("AS63949.asn.cymru.com", "TXT"): "63949 | US | arin | 2014-01-01 | AKAMAI-LINODE-AP, SG",
}


def _stub_cymru(monkeypatch, answers=_CYMRU_45):
    fake = _FakeDNSResolver({k: [_FakeTXTRecord(v)] for k, v in answers.items()})
    monkeypatch.setattr(sources, "get_resolver", lambda ns: fake)


class _NoHTTP:
    async def get(self, *a, **k):
        raise AssertionError("no HTTP lookup expected")


async def test_asn_cymru_parses_live_captured_answers(monkeypatch):
    # Verbatim answers from the real zone (captured 2026-12-25).
    _stub_cymru(monkeypatch, {
        ("8.8.8.8.origin.asn.cymru.com", "TXT"): "15169 | 8.8.8.0/24 | US | arin | 2023-12-28",
        ("AS15169.asn.cymru.com", "TXT"):
            "15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"})
    out = await enrich.asn_cymru("8.8.8.8", None)
    assert (out["asn"], out["org"], out["country"]) == ("AS15169", "GOOGLE - Google LLC, US", "US")


async def test_fill_ip_owner_only_asks_for_what_is_missing(monkeypatch):
    def boom(ns):
        raise AssertionError("no DNS lookup expected")
    monkeypatch.setattr(sources, "get_resolver", boom)
    # IPinfo already named an owner, in either payload shape: no lookups at all,
    # and the nested shape reaches the host just like the plain one.
    for info in ({"org": "AS1 Acme"}, {"asn": {"asn": "AS1", "name": "Acme"}}):
        out = await enrich.fill_ip_owner(_NoHTTP(), "45.79.10.20", info, None)
        h = Host("a.target.example")
        enrich.apply_ipinfo(h, out, "45.79.10.20")
        assert h.ip_asn == {"45.79.10.20": "AS1"} and h.ip_org == {"45.79.10.20": "Acme"}
    # A private address has no public owner to look up.
    assert await enrich.fill_ip_owner(_NoHTTP(), "10.0.0.5", {}, None) == {}
    # Cymru has a full answer, so RDAP (HTTP) is never asked; rDNS is kept.
    _stub_cymru(monkeypatch)
    out = await enrich.fill_ip_owner(_NoHTTP(), "45.79.10.20", {"hostname": "x.example"}, None)
    assert out == {"hostname": "x.example", "org": "AS63949 AKAMAI-LINODE-AP, SG", "country": "US"}


async def test_origin_mail_and_vt_lookups_share_the_keyless_fallback(monkeypatch):
    """These three paths called IPinfo directly, so a missing org stayed blank
    even though the README said Cymru/RDAP filled it."""
    from lrecon import vt as _vt
    _stub_cymru(monkeypatch)

    async def fake_get(url, timeout=None):
        assert "ipinfo.io" in url
        return _FakeResp(200, {})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    want = ("AS63949", "AKAMAI-LINODE-AP, SG")

    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    hosts = {"target.example": Host("target.example", ips=["104.16.5.5"]),
             "dev.target.example": Host("dev.target.example", ips=["45.79.10.20"])}
    res = await intel.cloudflare_origin_analysis(
        client, None, ["target.example"], hosts, {}, nets, active=False, resolver_ns=None)
    cand = res["candidates"]["45.79.10.20"]
    assert (cand["asn"], cand["org"]) == want

    monkeypatch.setattr(intel, "get_resolver",
                        lambda ns: _FakeDNSResolver({("mx.target.example", "A"): ["45.79.10.20"]}))
    mx = (await intel.mail_infra_lookup(
        client, [{"host": "mx.target.example", "priority": 1}], None, None))[0]
    assert (mx["asn"], mx["org"]) == want

    hist = {"target.example": {"ip_history": [{"ip": "45.79.10.20"}]}}
    await _vt.enrich_ip_history(client, hist, None, nets, {})
    row = hist["target.example"]["ip_history"][0]
    assert (row["asn"], row["org"]) == want


def _rdap_block(start, end, email):
    ents = [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", email]]]}] if email else []
    return _FakeResp(200, {"name": "NET", "startAddress": start, "endAddress": end, "entities": ents})


async def test_abuse_contacts_asks_once_per_netblock():
    client = _FakeEnumClient({
        "/ip/45.79.": _rdap_block("45.79.0.0", "45.79.255.255", "abuse@a.example"),
        "/ip/8.8.": _rdap_block("8.8.8.0", "8.8.8.255", None)})
    out, stats = await enrich.abuse_contacts(
        client, ["45.79.10.20", "45.79.200.1", "8.8.8.8", "10.0.0.1"], enrich.RateLimiter(1000))
    assert out == {"45.79.10.20": "abuse@a.example", "45.79.200.1": "abuse@a.example"}
    assert len(client.calls) == 2                       # two netblocks; private IP never sent
    assert stats == {"lookups": 2, "failed": 0, "skipped": 0}


async def test_abuse_contacts_reports_failures_and_gives_up_when_rdap_is_down():
    client = _FakeEnumClient({})                        # every lookup 404s
    ips = [f"45.79.{i}.1" for i in range(9)]
    out, stats = await enrich.abuse_contacts(client, ips, enrich.RateLimiter(1000))
    assert out == {} and len(client.calls) == enrich._ABUSE_MAX_FAILURES
    assert stats == {"lookups": 5, "failed": 5, "skipped": 4}


def test_host_abuse_contacts_pairs_each_contact_with_its_own_network():
    h = Host("a.target.example", ips=["45.79.10.20", "8.8.8.8"], abuse="abuse@a.example",
             ip_asn={"45.79.10.20": "AS1", "8.8.8.8": "AS2"},
             ip_org={"45.79.10.20": "Net A", "8.8.8.8": "Net B"},
             ip_abuse={"45.79.10.20": "abuse@a.example", "8.8.8.8": "abuse@b.example"})
    assert report.host_abuse_contacts([h]) == {"abuse@a.example": {"AS1 Net A"},
                                               "abuse@b.example": {"AS2 Net B"}}


async def test_enrich_ipinfo_includes_token_param_when_configured():
    async def fake_get(url, timeout=None):
        assert url == "https://ipinfo.io/8.8.8.8/json?token=abc123"
        return _FakeResp(200, {"org": "AS15169 Google LLC"})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await enrich.enrich_ipinfo(client, "8.8.8.8", "abc123")
    assert out["org"] == "AS15169 Google LLC"


async def test_enrich_ipinfo_batch_maps_ips_and_caches(tmp_path, monkeypatch):
    cache = _fresh_cache(tmp_path, monkeypatch)
    posts = {"n": 0}

    class _C:
        async def post(self, url, json=None, timeout=None):
            posts["n"] += 1
            assert url == "https://ipinfo.io/batch?token=tok"
            return _FakeResp(200, {ip: {"org": f"AS1 {ip}", "country": "US"} for ip in json})

    out = await enrich.enrich_ipinfo_batch(_C(), ["1.1.1.1", "2.2.2.2"], "tok")
    assert out["1.1.1.1"]["org"] == "AS1 1.1.1.1"
    assert posts["n"] == 1                                  # one /batch call, not per-IP
    # Each row was written through to the cache: a repeat serves without a POST.
    posts["n"] = 0
    again = await enrich.enrich_ipinfo_batch(_C(), ["1.1.1.1", "2.2.2.2"], "tok")
    assert again["2.2.2.2"]["country"] == "US"
    assert posts["n"] == 0


async def test_enrich_ipinfo_batch_falls_back_to_per_ip_on_batch_rejection(tmp_path, monkeypatch):
    # A free token that disallows /batch (non-200) must still return the same
    # data via the per-IP endpoint, so behaviour degrades gracefully.
    _fresh_cache(tmp_path, monkeypatch)

    class _C:
        async def post(self, url, json=None, timeout=None):
            return _FakeResp(403, None)
        async def get(self, url, timeout=None):
            return _FakeResp(200, {"org": "AS1 fallback"})

    out = await enrich.enrich_ipinfo_batch(_C(), ["1.1.1.1"], "tok")
    assert out["1.1.1.1"]["org"] == "AS1 fallback"


def test_use_shodan_ports_threshold():
    # No key → never Shodan (InternetDB keyless path).
    assert enrich.use_shodan_ports(None, 5, 200) is False
    # Key + within the cap → Shodan.
    assert enrich.use_shodan_ports("key", 200, 200) is True
    # Key + over the cap → InternetDB (the speedup switch).
    assert enrich.use_shodan_ports("key", 201, 200) is False
    # Cap of 0 disables the switch → always Shodan when a key is set.
    assert enrich.use_shodan_ports("key", 100000, 0) is True


def test_apply_ports_merges_and_tags_source():
    h = Host("a.target.example", ports=[80])
    enrich.apply_ports(h, {"ports": [443, 80], "vulns": ["CVE-2026-1"]}, "internetdb")
    assert h.ports == [80, 443]
    assert h.vulns == ["CVE-2026-1"]
    assert "internetdb" in h.enrich_src


# --------------------------------------------------------------------------- #
# Tech-stack confirmation (live probe vs. Shodan/InternetDB CPEs)
# --------------------------------------------------------------------------- #
def test_cpe_vendor_product_extracts_from_cpe23():
    assert enrich._cpe_vendor_product("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") == \
        ("apache", "http server")


def test_cpe_vendor_product_extracts_from_cpe22():
    assert enrich._cpe_vendor_product("cpe:/a:wordpress:wordpress:6.4.2") == \
        ("wordpress", "wordpress")


def test_cpe_vendor_product_handles_wildcards_and_short_strings():
    assert enrich._cpe_vendor_product("cpe:2.3:a:*:*:*:*:*:*:*:*:*:*") == (None, None)
    assert enrich._cpe_vendor_product("cpe:2.3:a") == (None, None)


def test_tech_stack_confirms_cpe_matches_product_name():
    assert enrich.tech_stack_confirms_cpe(["WordPress:6.4.2"],
                                          "cpe:2.3:a:wordpress:wordpress:6.4.2:*:*:*:*:*:*:*") is True
    assert enrich.tech_stack_confirms_cpe(["nginx"],
                                          "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") is False


def test_tech_stack_confirms_cpe_matches_underscore_normalized_product():
    # "http_server" (CPE) vs "Apache" (live tech) — vendor match via substring
    assert enrich.tech_stack_confirms_cpe(["Apache:2.4.49"],
                                          "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") is True


def test_tech_stack_confirms_cpe_false_when_no_tech_data():
    assert enrich.tech_stack_confirms_cpe([], "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") is False


def test_confirm_tech_stack_true_when_a_cpe_matches():
    h = Host("a.target.example", cpes=["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"], tech=["Apache:2.4.49"])
    assert enrich.confirm_tech_stack(h) is True


def test_confirm_tech_stack_false_when_no_cpe_matches():
    h = Host("a.target.example", cpes=["cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"], tech=["nginx"])
    assert enrich.confirm_tech_stack(h) is False


async def test_http_probe_populates_tech_so_cve_confirmation_can_run():
    """h.tech was only ever filled by the ProjectDiscovery httpx backend, so on a
    pure-Python run confirm_tech_stack() had nothing to compare against and
    returned None for every host — CVE tech-validation silently never ran."""
    class _Resp:
        status_code = 200
        headers = {"server": "nginx/1.18.0", "x-powered-by": "PHP/7.4"}
        text = "<html><title>hi</title></html>"
        url = "https://a.target.example/"

    class _C:
        async def get(self, url, **kwargs):
            return _Resp()

    h = Host("a.target.example", cpes=["cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"])
    await active.http_probe(_C(), h)
    assert h.tech == ["nginx/1.18.0", "PHP/7.4"]
    # The point of the fix: the comparison now actually resolves.
    assert enrich.confirm_tech_stack(h) is True


def test_fingerprint_detects_cms_and_frameworks():
    from lrecon import techfp
    # WordPress via body marker + meta generator version + cookie
    wp = techfp.fingerprint({}, '<meta name="generator" content="WordPress 6.4.2">'
                            '<link href="/wp-content/x.css">', ["wordpress_logged_in_abc"])
    assert "WordPress:6.4.2" in wp
    # Drupal via header; Next.js via body marker; ASP.NET version via header
    assert "Drupal" in techfp.fingerprint({"X-Drupal-Cache": "HIT"}, "", [])
    assert "Next.js" in techfp.fingerprint({}, '<script id="__NEXT_DATA__">{}</script>', [])
    assert "ASP.NET:4.0.30319" in techfp.fingerprint({"X-AspNet-Version": "4.0.30319"}, "", [])
    # Django via cookie
    assert "Django" in techfp.fingerprint({}, "", ["csrftoken", "sessionid"])


def test_fingerprint_is_quiet_on_a_plain_page_and_ignores_powered_by():
    from lrecon import techfp
    # A bare page yields nothing; X-Powered-By is left to the caller's base tech.
    assert techfp.fingerprint({"X-Powered-By": "PHP/7.4"},
                              "<html><body>hello</body></html>", []) == []


async def test_http_probe_fingerprints_the_body_for_cve_confirmation():
    from lrecon import active, enrich
    class _Resp:
        status_code = 200
        headers = {"server": "Apache"}
        text = '<html><meta name="generator" content="WordPress 6.4.2">' \
               '<div class="wp-content"></div></html>'
        url = "https://a.target.example/"
        cookies = {"wordpress_test": "1"}

    class _C:
        async def get(self, url, **kwargs):
            return _Resp()
    h = Host("a.target.example", cpes=["cpe:2.3:a:wordpress:wordpress:6.4.2:*:*:*:*:*:*:*"])
    await active.http_probe(_C(), h)
    assert any(t.startswith("WordPress") for t in h.tech)
    # Was None before (headers alone never named WordPress); now confirms live.
    assert enrich.confirm_tech_stack(h) is True


def test_security_headers_parses_headers_and_cookie_flags():
    from lrecon import headers
    hdr = {"Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
           "Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff"}
    cookies = ["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax", "trk=1; Path=/"]
    sec = headers.security_headers(hdr, cookies)
    assert sec["hsts"] == {"max_age": 63072000, "include_subdomains": True, "preload": True}
    assert sec["csp"] == "default-src 'self'"
    by = {c["name"]: c for c in sec["cookies"]}
    assert by["sid"]["secure"] and by["sid"]["httponly"] and by["sid"]["samesite"] == "lax"
    assert not by["trk"]["secure"] and not by["trk"]["httponly"]


def test_header_gaps_flags_missing_and_clears_when_hardened():
    from lrecon import headers
    sec = headers.security_headers({"Content-Security-Policy": "x"}, ["sid=1; Path=/"])
    gaps = headers.header_gaps(sec, scheme="https")
    assert "no HSTS" in gaps and "no X-Content-Type-Options" in gaps
    assert any("cookie 'sid' missing" in g for g in gaps)
    assert not any("X-Frame-Options" in g for g in gaps)      # CSP supersedes XFO
    hardened = headers.security_headers({
        "Strict-Transport-Security": "max-age=1", "Content-Security-Policy": "x",
        "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer", "Permissions-Policy": "geolocation=()"}, [])
    assert headers.header_gaps(hardened, "https") == []


async def test_http_probe_captures_security_headers():
    from lrecon import active
    class _Resp:
        status_code = 200
        headers = {"server": "nginx", "Strict-Transport-Security": "max-age=100",
                   "set-cookie": "sid=1; Secure; HttpOnly"}
        text = "<html></html>"
        url = "https://a.target.example/"
        cookies = {}

    class _C:
        async def get(self, url, **kwargs):
            return _Resp()
    h = Host("a.target.example")
    await active.http_probe(_C(), h)
    assert h.sec_headers["hsts"]["max_age"] == 100
    assert h.sec_headers["cookies"][0]["secure"] is True


def test_fingerprint_waf_identifies_major_cdns():
    from lrecon import waf
    assert waf.fingerprint_waf({"CF-Ray": "abc", "Server": "cloudflare"}) == "Cloudflare"
    assert waf.fingerprint_waf({"X-Akamai-Transformed": "9", "Server": "AkamaiGHost"}) == "Akamai"
    assert waf.fingerprint_waf({"X-Amz-Cf-Id": "xyz", "Via": "1.1 x.cloudfront.net"}) == "CloudFront"
    assert waf.fingerprint_waf({"X-Served-By": "cache-lhr", "Via": "1.1 varnish"}) == "Fastly"
    assert waf.fingerprint_waf({"X-Iinfo": "1-2-3"}) == "Imperva Incapsula"
    assert waf.fingerprint_waf({"X-Sucuri-ID": "1", "Server": "Sucuri/Cloudproxy"}) == "Sucuri"
    assert waf.fingerprint_waf({"Server": "nginx"}) is None


def test_fingerprint_waf_falls_back_to_cloudflare_ip_range():
    import ipaddress
    from lrecon import waf
    from lrecon.common import CF_FALLBACK
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    assert waf.fingerprint_waf({"Server": "nginx"}, ip="104.16.5.5", cf_nets=nets) == "Cloudflare"


async def test_http_probe_captures_waf():
    from lrecon import active
    class _Resp:
        status_code = 200
        headers = {"server": "cloudflare", "cf-ray": "7a-LHR"}
        text = "<html></html>"
        url = "https://a.target.example/"
        cookies = {}

    class _C:
        async def get(self, url, **kwargs):
            return _Resp()
    h = Host("a.target.example")
    await active.http_probe(_C(), h)
    assert h.waf == "Cloudflare"


def test_confirm_tech_stack_none_when_no_live_tech_or_no_cpes():
    assert enrich.confirm_tech_stack(Host("a.target.example", cpes=["cpe:2.3:a:x:y:1:*"], tech=[])) is None
    assert enrich.confirm_tech_stack(Host("a.target.example", cpes=[], tech=["nginx"])) is None


# --------------------------------------------------------------------------- #
# Passive enum: crt.sh retry/backoff hardening
# --------------------------------------------------------------------------- #
class _FakeResp:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data
        self.content = b"1" if data is not None else b""

    def json(self):
        return self._data


class _FakeRespText:
    """Response whose body is text (bucket listing XML), not JSON."""
    def __init__(self, status_code, text="", headers=None):
        self.status_code = status_code
        self.text = text
        self.content = text.encode()
        self.headers = headers or {}

    def json(self):
        raise ValueError("not json")


class _FlakyClient:
    """Replays canned responses/exceptions in order; counts calls and records
    the URLs requested (callers assert on query-form alternation)."""
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0
        self.urls = []

    async def get(self, url, timeout=None, **kwargs):
        self.calls += 1
        self.urls.append(url)
        resp = self._responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp


async def test_enum_crtsh_retries_non_200_then_succeeds_and_includes_common_name(monkeypatch):
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(sources.asyncio, "sleep", no_sleep)
    client = _FlakyClient([
        _FakeResp(429),
        _FakeResp(200, [{"name_value": "a.target.example\nb.target.example", "common_name": "c.target.example"}]),
    ])
    out = await sources.enum_crtsh(client, "target.example")
    assert out == {"a.target.example", "b.target.example", "c.target.example"}
    assert client.calls == 2


async def test_enum_crtsh_gives_up_after_max_attempts(monkeypatch):
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(sources.asyncio, "sleep", no_sleep)
    client = _FlakyClient([_FakeResp(503)] * 5)
    out = await sources.enum_crtsh(client, "target.example")
    assert out == set()
    assert client.calls == 5
    # Alternates the two query forms so a planner timeout on one form doesn't
    # burn every attempt.
    assert any("?q=" in u for u in client.urls)
    assert any("identity=" in u for u in client.urls)


async def test_enum_crtsh_stops_early_on_non_retryable_4xx(monkeypatch):
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(sources.asyncio, "sleep", no_sleep)
    client = _FlakyClient([_FakeResp(404)] * 5)
    out = await sources.enum_crtsh(client, "target.example")
    assert out == set()
    assert client.calls == 1        # 404 won't fix itself — don't burn retries


async def test_enum_crtsh_retries_200_with_non_list_body(monkeypatch):
    """A 200 carrying an HTML error page / dict is a crt.sh failure mode, not an
    empty result — it must be retried, not accepted as 'no certs'."""
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(sources.asyncio, "sleep", no_sleep)
    client = _FlakyClient([
        _FakeResp(200, {"error": "hosed"}),
        _FakeResp(200, [{"name_value": "a.target.example", "common_name": None}]),
    ])
    out = await sources.enum_crtsh(client, "target.example")
    assert out == {"a.target.example"}
    assert client.calls == 2


async def test_brave_key_is_not_validated_unless_dorking():
    """Brave has no free account endpoint, so validating the key *is* spending a
    search. Charging every ordinary scan one out of 2k/mo — for a key that run
    was never going to use — eats the opt-in dorking budget."""
    class _C:
        def __init__(self):
            self.calls = []

        async def get(self, url, **kwargs):
            self.calls.append(url)
            return _FakeResp(200, {})

    from lrecon import core
    without = _C()
    await core.verify_keys(without, {"brave": "k"}, dorking=False)
    assert without.calls == []                     # no quota spent on an ordinary scan

    with_dork = _C()
    await core.verify_keys(with_dork, {"brave": "k"}, dorking=True)
    assert any("search.brave.com" in u for u in with_dork.calls)


async def test_bad_vt_and_otx_keys_are_nulled_out():
    class _C:
        async def get(self, url, **kwargs):
            return _FakeResp(401, {})

    from lrecon import core
    keys = {"vt": "bad", "otx": "bad"}
    await core.verify_keys(_C(), keys)
    assert keys["vt"] is None and keys["otx"] is None


async def test_every_passive_source_enforces_the_label_boundary():
    """ROE, not cosmetics: an out-of-scope lookalike admitted here gets resolved,
    probed and port-scanned on a non-passive run. Only crt.sh checked the
    boundary; every other source used a bare endswith, and so did passive_enum's
    own filter."""
    lookalike, real = "m.testexample.com", "dev.example.com"

    otx = await sources.enum_otx(_FakeEnumClient({"otx.alienvault.com": _FakeResp(
        200, {"passive_dns": [{"hostname": real}, {"hostname": lookalike}]})}), "example.com")
    assert otx == {real}

    anubis = await sources.enum_anubis(_FakeEnumClient(
        {"anubisdb.com": _FakeResp(200, [real, lookalike])}), "example.com")
    assert anubis == {real}

    wayback = await sources.enum_wayback(_FakeEnumClient({"web.archive.org": _FakeResp(
        200, [["original"], [f"https://{real}/p"], [f"https://{lookalike}/p"]])}), "example.com")
    assert wayback == {real}

    certspotter = await sources.enum_certspotter(_FakeEnumClient(
        {"certspotter.com": _FakeResp(200, [{"dns_names": [real, lookalike]}])}), "example.com")
    assert certspotter == {real}

    hackertarget = await sources.enum_hackertarget(_FakeEnumClient(
        {"hackertarget.com": _FakeRespText(200, f"{real},1.2.3.4\n{lookalike},5.6.7.8")}),
        "example.com")
    assert hackertarget == {real}


async def test_enum_hackertarget_parses_csv_host_ip_lines():
    body = "www.target.example,1.2.3.4\napi.target.example,5.6.7.8\ntarget.example,9.9.9.9"
    out = await sources.enum_hackertarget(_FakeEnumClient(
        {"api.hackertarget.com": _FakeRespText(200, body)}), "target.example")
    assert out == {"www.target.example", "api.target.example", "target.example"}
    assert not out.failed


async def test_enum_hackertarget_quota_exceeded_is_failed_not_empty():
    # The free tier answers 200 with this body over the daily cap — it must read
    # as a blocked source, not "this domain has no hosts".
    out = await sources.enum_hackertarget(_FakeEnumClient(
        {"api.hackertarget.com": _FakeRespText(
            200, "API count exceeded - Increase Quota with Membership")}), "target.example")
    assert out == set() and out.failed and "exceeded" in out.detail.lower()


async def test_enum_hackertarget_error_body_is_failed():
    out = await sources.enum_hackertarget(_FakeEnumClient(
        {"api.hackertarget.com": _FakeRespText(200, "error check your search parameter")}),
        "target.example")
    assert out == set() and out.failed


async def test_enum_hackertarget_empty_success_is_empty_not_failed():
    # A domain with no indexed hostnames returns a successful empty/"no records"
    # body — a valid empty result, not a blocked source (the P2 fix).
    for body in ("", "No records found"):
        out = await sources.enum_hackertarget(_FakeEnumClient(
            {"api.hackertarget.com": _FakeRespText(200, body)}), "target.example")
        assert out == set() and not out.failed


async def test_enum_hackertarget_csv_row_named_error_is_not_mistaken_for_error():
    # A real subdomain line like "error.x,1.2.3.4" has a comma, so it parses as a
    # host and never trips the comma-less error-body classifier.
    out = await sources.enum_hackertarget(_FakeEnumClient(
        {"api.hackertarget.com": _FakeRespText(200, "error.target.example,1.2.3.4")}),
        "target.example")
    assert out == {"error.target.example"} and not out.failed


async def test_passive_enum_filter_also_rejects_lookalikes(monkeypatch):
    """The final filter is the backstop — a source added later must not be able
    to reintroduce the hole by reaching for endswith."""
    async def leaky(client, domain, api_key=None):
        return {"m.testexample.com", "dev.example.com"}

    monkeypatch.setattr(sources, "enum_otx", leaky)
    for name in ("enum_certspotter", "enum_anubis", "enum_wayback"):
        monkeypatch.setattr(sources, name, lambda c, d: asyncio.sleep(0, result=set()))
    monkeypatch.setattr(sources, "enum_subfinder", lambda d: asyncio.sleep(0, result=set()))
    monkeypatch.setattr(sources, "enum_crtsh_best",
                        lambda c, d, use_psql=True: asyncio.sleep(0, result=set()))
    host_sources, per_source, _failed = await sources.passive_enum(None, ["example.com"], {})
    assert "m.testexample.com" not in host_sources
    assert per_source["otx"] == 1


def test_brute_candidates_expands_wordlist_and_permutes_known_labels():
    cands = sources.brute_candidates(
        ["example.com"],
        known_hosts={"example.com", "app.example.com"},
        wordlist=["www", "api", "www"],           # dupe collapses
        permute=True)
    # wordlist x domain
    assert "www.example.com" in cands and "api.example.com" in cands
    # permutations of the known leftmost label `app`
    assert "app-dev.example.com" in cands
    assert "dev-app.example.com" in cands
    assert "dev.app.example.com" in cands
    # already-known hosts are not re-queued
    assert "app.example.com" not in cands and "example.com" not in cands


def test_brute_candidates_stays_in_scope_and_respects_cap():
    # A lookalike wordlist entry can't widen scope, and the cap bounds the set.
    cands = sources.brute_candidates(
        ["example.com"], known_hosts=set(),
        wordlist=["ok", "..evil"], permute=False)
    assert "ok.example.com" in cands
    assert all(sources.name_in_scope(c, "example.com") for c in cands)
    capped = sources.brute_candidates(
        ["example.com"], known_hosts=set(),
        wordlist=[f"w{i}" for i in range(100)], permute=False, cap=10)
    assert len(capped) == 10


def test_brute_candidates_prioritises_base_wordlist_under_a_tight_cap():
    # A large known-host set produces many permutations; a tight cap must still
    # run the base wordlist sweep rather than being flooded by permutations.
    known = {f"h{i}.example.com" for i in range(50)}
    cands = sources.brute_candidates(
        ["example.com"], known_hosts=known, wordlist=["www", "api"],
        permute=True, cap=2)
    assert cands == {"www.example.com", "api.example.com"}


def test_load_wordlist_reads_bundled_default_and_custom_path(tmp_path):
    default = sources.load_wordlist()
    assert "www" in default and "api" in default        # bundled labels
    assert all(not w.startswith("#") for w in default)  # comments skipped
    p = tmp_path / "wl.txt"
    p.write_text("# header\nadmin\n\nportal\n")
    assert sources.load_wordlist(str(p)) == ["admin", "portal"]


async def test_wayback_paths_groups_in_scope_paths_and_drops_assets():
    rows = [["original"],
            ["https://app.example.com/admin"],
            ["https://app.example.com/admin"],            # dupe collapses
            ["https://app.example.com/login?next=/x"],    # query stripped
            ["https://app.example.com/logo.png"],         # asset dropped
            ["https://app.example.com/bundle.js"],        # asset dropped
            ["https://m.testexample.com/secret"]]         # out of scope
    out = await sources.wayback_paths(
        _FakeEnumClient({"web.archive.org": _FakeResp(200, rows)}), "example.com")
    assert out == {"app.example.com": ["/admin", "/login"]}
    assert "m.testexample.com" not in out


async def test_wayback_paths_caps_per_host():
    rows = [["original"]] + [[f"https://a.example.com/p{i}"] for i in range(20)]
    out = await sources.wayback_paths(
        _FakeEnumClient({"web.archive.org": _FakeResp(200, rows)}),
        "example.com", per_host_cap=5)
    assert len(out["a.example.com"]) == 5


async def test_verify_wayback_paths_keeps_live_drops_404():
    from lrecon import active
    host = Host("a.example.com", ips=["1.2.3.4"], http_status=200, scheme="https")
    status_by_path = {"/admin": 200, "/old": 401, "/gone": 404, "/err": 500}

    class _C:
        async def get(self, url, **kwargs):
            path = "/" + url.split("://", 1)[1].split("/", 1)[1]
            return _FakeResp(status_by_path[path])
    await active.verify_wayback_paths(_C(), host, list(status_by_path), asyncio.Semaphore(4))
    got = {e["path"]: e["status"] for e in host.endpoints}
    assert got == {"/admin": 200, "/old": 401, "/err": 500}   # 404 dropped
    assert all(e["source"] == "wayback" for e in host.endpoints)


def test_rediscovered_sensitive_path_becomes_an_entry_point():
    from lrecon import intel
    h = Host("a.example.com", http_status=200, scheme="https", endpoints=[
        {"path": "/admin", "status": 200, "source": "wayback"},      # sensitive, live -> high
        {"path": "/wp-admin", "status": 401, "source": "wayback"},   # sensitive, gated -> medium
        {"path": "/login", "status": 200, "source": "wayback"},      # legit, not flagged
        {"path": "/admin", "status": 404, "source": "wayback"},      # gone, not flagged
    ])
    eps = intel.summarize_entry_points([h], {}, [], {}, [], [])
    exposed = [e for e in eps if e["type"] == "exposed-endpoint"]
    targets = {e["target"]: e["severity"] for e in exposed}
    assert targets == {"a.example.com/admin": "high", "a.example.com/wp-admin": "medium"}


def test_scan_text_flags_known_secret_shapes_and_masks_them():
    from lrecon import secrets
    text = ('const a="AKIAIOSFODNN7EXAMPLE";'
            'g="AIza' + "b" * 35 + '";'
            'jwt="eyJ' + "a" * 12 + "." + "b" * 12 + "." + "c" * 12 + '";'
            'api_key = "s3cr3tvalue0123456789";')
    found = {f["kind"] for f in secrets.scan_text(text, "https://x/app.js")}
    assert {"aws-access-key", "google-api-key", "jwt", "generic-secret-assignment"} <= found
    # Values are masked, never reproduced in full.
    aws = next(f for f in secrets.scan_text(text) if f["kind"] == "aws-access-key")
    assert "AKIAIOSFODNN7EXAMPLE" not in aws["masked"] and aws["masked"].startswith("AKIA")


def test_scan_text_is_quiet_on_benign_text():
    from lrecon import secrets
    assert secrets.scan_text("just some ordinary page text with a url /api/v1/users") == []


async def test_discover_endpoints_finds_api_docs_and_same_origin_js_secrets():
    from lrecon import active
    host = Host("a.example.com", ips=["1.2.3.4"], http_status=200, scheme="https")
    base = "https://a.example.com"
    html = ('<html><script src="/app.js"></script>'
            '<script src="https://cdn.other.example/vendor.js"></script></html>')
    js = 'var k="AKIAIOSFODNN7EXAMPLE";\n//# sourceMappingURL=/app.js.map'
    routes = {base + "/openapi.json": (200, ""), base: (200, html), base + "/app.js": (200, js)}

    class _C:
        async def get(self, url, **kwargs):
            if "cdn.other.example" in url:
                raise AssertionError("third-party JS must not be fetched")
            status, text = routes.get(url, (404, ""))
            return _FakeRespText(status, text)
    await active.discover_endpoints(_C(), host, asyncio.Semaphore(4))
    paths = {e["path"] for e in host.endpoints}
    assert "/openapi.json" in paths                                  # api-doc probe
    assert any(e["source"] == "js-sourcemap" for e in host.endpoints)  # sourcemap ref
    assert any(s["kind"] == "aws-access-key" for s in host.js_secrets)  # same-origin JS


async def test_probe_vcs_config_records_content_validated_hit():
    from lrecon import active
    host = Host("a.example.com", ips=["1.2.3.4"], http_status=200, scheme="https")
    base = "https://a.example.com"
    # A real exposed git dir: /.git/HEAD serves a ref line, /.git/config a [core]
    # block. Everything else 404s.
    routes = {
        base + "/.git/HEAD": (200, "ref: refs/heads/main\n"),
        base + "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n"),
    }

    class _C:
        async def get(self, url, **kwargs):
            status, text = routes.get(url, (404, ""))
            return _FakeRespText(status, text)

    await active.probe_vcs_config(_C(), host, asyncio.Semaphore(4))
    hits = {e["path"]: e for e in host.endpoints}
    assert hits["/.git/HEAD"]["source"] == "vcs-config"
    assert hits["/.git/config"]["source"] == "vcs-config"
    assert "/.env" not in hits  # not served → not recorded


async def test_probe_vcs_config_rejects_soft_404_html():
    from lrecon import active
    host = Host("a.example.com", ips=["1.2.3.4"], http_status=200, scheme="https")

    class _C:
        # A server that answers every path with a styled 200 HTML error page.
        async def get(self, url, **kwargs):
            return _FakeRespText(200, "<html><body>Not Found</body></html>")

    await active.probe_vcs_config(_C(), host, asyncio.Semaphore(4))
    assert host.endpoints == []  # content validation rejects the soft-404 body


def test_vcs_config_paths_flow_into_exposed_endpoint_entry_points():
    from lrecon import intel, active
    # Every VCS/config path LRecon probes must be recognized as sensitive so it
    # auto-raises as an exposed-endpoint entry point (no dedicated entry block).
    for path, _ in active._VCS_CONFIG_CHECKS:
        assert intel._is_sensitive_path(path), f"{path} not flagged sensitive"


def test_ssh_tech_extracts_openssh_version():
    from lrecon import active
    assert active._ssh_tech("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1") == "OpenSSH:8.9"
    assert active._ssh_tech("SSH-2.0-Go") == "Go"
    assert active._ssh_tech("garbage") is None


async def test_grab_banners_captures_ssh_and_tls_and_feeds_tech(monkeypatch):
    from lrecon import active
    h = Host("a.target.example", ips=["1.2.3.4"], ports=[22, 443, 80])

    async def fake_read(ip, port, timeout=4.0):
        return {22: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", 80: None}.get(port)

    async def fake_cert(ip, port, **kw):
        return {"cn": "a.target.example", "issuer": "Let's Encrypt",
                "not_after": "2026-12-31T00:00:00"}
    monkeypatch.setattr(active, "_read_banner", fake_read)
    monkeypatch.setattr(active, "fetch_cert", fake_cert)
    await active.grab_banners(h, h.ports, asyncio.Semaphore(4))
    by_port = {b["port"]: b for b in h.banners}
    assert by_port[22]["service"] == "ssh" and "OpenSSH_8.9" in by_port[22]["banner"]
    assert by_port[443]["service"] == "tls" and "Let's Encrypt" in by_port[443]["banner"]
    assert 80 not in by_port                       # a silent HTTP port yields nothing
    assert "OpenSSH:8.9" in h.tech                 # SSH version feeds CVE confirmation


def test_js_secret_and_open_api_doc_become_entry_points():
    from lrecon import intel
    h = Host("a.example.com", http_status=200, scheme="https",
             endpoints=[{"path": "/openapi.json", "status": 200, "source": "api-doc"},
                        {"path": "/robots.txt", "status": 200, "source": "api-doc"}],
             js_secrets=[{"kind": "aws-access-key", "url": "https://a.example.com/app.js",
                          "masked": "AKIA…MPLE (20 chars)"}])
    eps = intel.summarize_entry_points([h], {}, [], {}, [], [])
    types = {e["type"] for e in eps}
    assert "leaked-secret" in types                       # JS secret -> entry point
    exposed = {e["target"] for e in eps if e["type"] == "exposed-endpoint"}
    assert "a.example.com/openapi.json" in exposed         # spec flagged
    assert "a.example.com/robots.txt" not in exposed       # robots is not a lead


def test_crtsh_name_in_scope_enforces_label_boundary():
    # A bare endswith() accepts testexample.com for example.com — confirmed
    # live that crt.sh's %.example.com pattern returns such names.
    assert sources._crtsh_name_in_scope("dev.example.com", "example.com") is True
    assert sources._crtsh_name_in_scope("example.com", "example.com") is True
    assert sources._crtsh_name_in_scope("m.testexample.com", "example.com") is False
    assert sources._crtsh_name_in_scope("testexample.com", "example.com") is False
    # rfc822Name subjects are not hosts to scan
    assert sources._crtsh_name_in_scope("subjectname@example.com", "example.com") is False
    assert sources._crtsh_name_in_scope("", "example.com") is False


def test_parse_crtsh_rows_scopes_and_strips(monkeypatch):
    rows = [{"name_value": "*.a.target.example\nb.target.example\nevil.notx.example\nuser@target.example",
             "common_name": "c.target.example."},
            "not-a-dict"]
    assert sources._parse_crtsh_rows(rows, "target.example") == {"a.target.example", "b.target.example", "c.target.example"}


# --------------------------------------------------------------------------- #
# crt.sh direct-Postgres fallback (bypasses the flaky HTTP frontend entirely)
# --------------------------------------------------------------------------- #
async def test_crtsh_psql_parses_rows(monkeypatch):
    monkeypatch.setattr(backends, "have", lambda t: True)
    seen = {}
    async def fake_run(cmd, stdin=None, timeout=900, env=None):
        seen["timeout"] = timeout
        seen["env"] = env or {}
        return "a.target.example\nb.target.example\n"
    monkeypatch.setattr(backends, "_run", fake_run)
    rows = await backends.crtsh_psql("target.example")
    assert rows == ["a.target.example", "b.target.example"]
    # Short, bounded budgets: raw TCP :5432 hangs rather than refusing where it
    # is firewalled, so an unbounded first tier would stall the whole run.
    assert seen["timeout"] == backends.CRTSH_PSQL_TIMEOUT
    assert seen["env"]["PGCONNECT_TIMEOUT"] == str(backends.CRTSH_PSQL_CONNECT_TIMEOUT)
    assert "statement_timeout" in seen["env"]["PGOPTIONS"]


async def test_crtsh_psql_not_on_path_returns_none(monkeypatch):
    monkeypatch.setattr(backends, "have", lambda t: False)
    assert await backends.crtsh_psql("target.example") is None


async def test_crtsh_psql_empty_output_returns_none(monkeypatch):
    # Covers both a genuinely empty result and a silent connection failure —
    # either way the caller falls back to the HTTP path as cheap insurance.
    monkeypatch.setattr(backends, "have", lambda t: True)
    async def fake_run(cmd, stdin=None, timeout=900, env=None):
        return ""
    monkeypatch.setattr(backends, "_run", fake_run)
    assert await backends.crtsh_psql("target.example") is None


async def test_enum_crtsh_best_uses_psql_when_it_succeeds(monkeypatch):
    async def fake_psql(domain):
        return ["a.target.example", "*.b.target.example", "unrelated.example.com"]
    monkeypatch.setattr(backends, "crtsh_psql", fake_psql)
    async def fail_if_called(client, domain):
        raise AssertionError("must not fall back to HTTP when psql already succeeded")
    monkeypatch.setattr(sources, "enum_crtsh", fail_if_called)
    out = await sources.enum_crtsh_best(None, "target.example")
    assert out == {"a.target.example", "b.target.example"}


async def test_enum_crtsh_best_falls_back_to_http_when_psql_unavailable(monkeypatch):
    async def fake_psql(domain):
        return None
    monkeypatch.setattr(backends, "crtsh_psql", fake_psql)
    async def fake_http(client, domain):
        return {"c.target.example"}
    monkeypatch.setattr(sources, "enum_crtsh", fake_http)
    out = await sources.enum_crtsh_best(None, "target.example")
    assert out == {"c.target.example"}


async def test_enum_crtsh_best_no_pd_skips_psql_entirely(monkeypatch):
    async def fail_if_called(domain):
        raise AssertionError("psql must not be tried when use_psql=False (--no-pd)")
    monkeypatch.setattr(backends, "crtsh_psql", fail_if_called)
    async def fake_http(client, domain):
        return {"d.target.example"}
    monkeypatch.setattr(sources, "enum_crtsh", fake_http)
    out = await sources.enum_crtsh_best(None, "target.example", use_psql=False)
    assert out == {"d.target.example"}


def test_parse_nvd_vuln_extracts_cvss_vector_desc_and_dos_flag():
    v = {"cve": {"id": "CVE-2026-1",
                 "descriptions": [{"lang": "en", "value": "Auth bypass allows remote code execution."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {
                     "baseScore": 9.8,
                     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}}
    parsed = enrich._parse_nvd_vuln(v)
    assert parsed["id"] == "CVE-2026-1"
    assert parsed["cvss"] == 9.8
    assert parsed["dos_only"] is False
    assert "Auth bypass" in parsed["desc"]


def test_parse_nvd_vuln_flags_availability_only_impact_as_dos():
    v = {"cve": {"id": "CVE-2026-2", "descriptions": [],
                 "metrics": {"cvssMetricV31": [{"cvssData": {
                     "baseScore": 7.5,
                     "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}}]}}}
    parsed = enrich._parse_nvd_vuln(v)
    assert parsed["dos_only"] is True


def test_is_dos_only_handles_v2_vectors_and_missing_vector():
    assert enrich._is_dos_only("AV:N/AC:L/Au:N/C:N/I:N/A:C") is True     # CVSS v2 DoS-only
    assert enrich._is_dos_only("AV:N/AC:L/Au:N/C:C/I:C/A:C") is False    # v2, also confidentiality/integrity
    assert enrich._is_dos_only(None) is False                           # no vector data -> can't classify


async def test_poc_lookup_parses_and_sorts_by_stars(monkeypatch):
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(enrich.asyncio, "sleep", no_sleep)
    client = _FlakyClient([_FakeResp(200, [
        {"html_url": "https://github.com/a/low-stars", "stargazers_count": 2},
        {"html_url": "https://github.com/b/high-stars", "stargazers_count": 50},
    ])])
    limiter = enrich.RateLimiter(per_second=1000)
    out = await enrich.poc_lookup(client, "CVE-2024-1234", {}, limiter)
    assert [p["url"] for p in out] == [
        "https://github.com/b/high-stars", "https://github.com/a/low-stars"]


async def test_poc_lookup_404_means_no_poc_and_caches():
    client = _FlakyClient([_FakeResp(404)])
    cache = {}
    limiter = enrich.RateLimiter(per_second=1000)
    out = await enrich.poc_lookup(client, "CVE-2024-9999", cache, limiter)
    assert out == []
    assert cache["CVE-2024-9999"] == []
    assert client.calls == 1
    # second call hits the cache, no further request
    out2 = await enrich.poc_lookup(client, "CVE-2024-9999", cache, limiter)
    assert out2 == []
    assert client.calls == 1


async def test_poc_lookup_transient_failures_retried_not_cached_as_no_poc(monkeypatch):
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(enrich.asyncio, "sleep", no_sleep)
    client = _FlakyClient([_FakeResp(429), _FakeResp(503), _FakeResp(500)])
    cache = {}
    limiter = enrich.RateLimiter(per_second=1000)
    out = await enrich.poc_lookup(client, "CVE-2024-5555", cache, limiter)
    assert out is None                            # unresolved, not a confirmed absence
    assert "CVE-2024-5555" not in cache           # must not be cached as a false negative
    assert client.calls == 3                      # exhausted all 3 attempts


async def test_poc_lookup_recovers_after_a_transient_failure(monkeypatch):
    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(enrich.asyncio, "sleep", no_sleep)
    client = _FlakyClient([
        _FakeResp(429),
        _FakeResp(200, [{"html_url": "https://github.com/a/poc", "stargazers_count": 1}]),
    ])
    cache = {}
    limiter = enrich.RateLimiter(per_second=1000)
    out = await enrich.poc_lookup(client, "CVE-2024-6666", cache, limiter)
    assert out == [{"url": "https://github.com/a/poc", "stars": 1}]
    assert cache["CVE-2024-6666"] == out


def test_cve_severity_poc_floors_medium_and_low_to_high():
    assert intel._cve_severity(3.1, has_poc=True) == "high"     # low -> high
    assert intel._cve_severity(5.0, has_poc=True) == "high"     # medium -> high
    assert intel._cve_severity(9.8, has_poc=True) == "critical"  # already above high -> unchanged
    assert intel._cve_severity(3.1, has_poc=False) == "low"     # no poc -> unaffected


def test_summarize_entry_points_poc_confirmed_cve_ranks_ahead_of_higher_cvss():
    h = Host("legacy.target.example", nvd_cves=[
        {"id": "CVE-2024-HIGH", "cvss": 8.8, "desc": "High CVSS, no known exploit"},
        {"id": "CVE-2024-POC", "cvss": 4.5, "desc": "Medium CVSS but has a public PoC",
         "poc": [{"url": "https://github.com/x/poc", "stars": 10}]},
    ])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    summary = eps[0]["summary"]
    # PoC-confirmed CVE (lower CVSS) still sorts ahead of the higher-CVSS one.
    assert summary.index("CVE-2024-POC") < summary.index("CVE-2024-HIGH")
    assert "1 with public PoC" in summary
    assert "[PoC]" in summary


def test_cve_severity_kev_forces_critical():
    assert intel._cve_severity(5.0, kev=True) == "critical"           # medium -> critical
    assert intel._cve_severity(2.0, kev=True) == "critical"           # low -> critical
    assert intel._cve_severity(5.0, has_poc=True, kev=False) == "high"  # poc only, no KEV


def test_summarize_entry_points_kev_cve_ranks_first_and_is_noted():
    h = Host("legacy.target.example", tech_confirmed=True, nvd_cves=[
        {"id": "CVE-2024-HIGH", "cvss": 8.8},
        {"id": "CVE-2021-KEV", "cvss": 5.0, "kev": True, "epss": 0.97},
    ])
    eps = intel.summarize_entry_points([h], {"detected": False, "candidates": {}}, [], {}, [], [])
    assert len(eps) == 1
    ep = eps[0]
    assert ep["severity"] == "critical"                              # KEV floors to critical
    s = ep["summary"]
    assert s.index("CVE-2021-KEV") < s.index("CVE-2024-HIGH")        # KEV ranks first
    assert "CISA KEV" in s and "EPSS 97%" in s


def test_kev_cve_is_capped_to_high_when_tech_unconfirmed():
    # tech_confirmed defaults to None (no live tech data) — a KEV CVE stays a
    # lead but must not outrank a confirmed finding, so it caps at high.
    h = Host("legacy.target.example", nvd_cves=[{"id": "CVE-2021-KEV", "cvss": 5.0, "kev": True}])
    eps = intel.summarize_entry_points([h], {"detected": False, "candidates": {}}, [], {}, [], [])
    assert eps[0]["severity"] == "high"


async def test_load_kev_parses_the_catalog():
    from lrecon import kev
    class _C:
        async def get(self, url, **kw):
            return _FakeResp(200, {"vulnerabilities": [{"cveID": "CVE-1"}, {"cveID": "CVE-2"}, {}]})
    assert await kev.load_kev(_C()) == {"CVE-1", "CVE-2"}


async def test_epss_scores_parses_and_batches(monkeypatch):
    from lrecon import kev
    monkeypatch.setattr(kev, "_EPSS_BATCH", 2)
    calls = []
    class _C:
        async def get(self, url, params=None, **kw):
            calls.append(params["cve"])
            return _FakeResp(200, {"data": [{"cve": c, "epss": "0.5"}
                                            for c in params["cve"].split(",")]})
    out = await kev.epss_scores(_C(), ["CVE-1", "CVE-2", "CVE-3"])
    assert out == {"CVE-1": 0.5, "CVE-2": 0.5, "CVE-3": 0.5}
    assert len(calls) == 2                                            # 3 ids / batch 2 -> 2 requests


def _fresh_cache(tmp_path, monkeypatch, enabled=True):
    from lrecon import cache
    monkeypatch.setattr(cache, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(cache, "_enabled", enabled)      # auto-restored after test
    monkeypatch.setattr(cache, "_ttl_override", None)
    monkeypatch.setattr(cache, "_stats", {"hit": 0, "miss": 0})
    return cache


def test_cache_roundtrips_and_expires_past_ttl(tmp_path, monkeypatch):
    cache = _fresh_cache(tmp_path, monkeypatch)
    cache.cache_set("nvd", "cpe:x", [{"id": "CVE-1"}])
    assert cache.cache_get("nvd", "cpe:x", ttl=100000) == [{"id": "CVE-1"}]
    # An entry older than the TTL is a miss (age it to the epoch).
    cache._path("nvd", "cpe:x").write_text('{"ts": 0, "value": [{"id": "CVE-1"}]}')
    assert cache.cache_get("nvd", "cpe:x", ttl=100) is None


async def test_cached_serves_second_call_from_disk(tmp_path, monkeypatch):
    cache = _fresh_cache(tmp_path, monkeypatch)
    calls = {"n": 0}

    async def fetch():
        calls["n"] += 1
        return {"org": "Acme"}
    a = await cache.cached("ipinfo", "1.2.3.4", fetch)
    b = await cache.cached("ipinfo", "1.2.3.4", fetch)
    assert a == b == {"org": "Acme"}
    assert calls["n"] == 1                               # second call hit the cache
    assert cache.stats() == {"hit": 1, "miss": 1}


async def test_cached_disabled_always_fetches_and_never_stores_empty(tmp_path, monkeypatch):
    cache = _fresh_cache(tmp_path, monkeypatch, enabled=False)
    calls = {"n": 0}

    async def fetch():
        calls["n"] += 1
        return {"x": 1}
    await cache.cached("ipinfo", "9.9.9.9", fetch)
    await cache.cached("ipinfo", "9.9.9.9", fetch)
    assert calls["n"] == 2                               # disabled -> no caching

    monkeypatch.setattr(cache, "_enabled", True)
    async def empty():
        return {}
    await cache.cached("ipinfo", "8.8.8.8", empty)
    assert cache.cache_get("ipinfo", "8.8.8.8", ttl=100000) is None   # empty never cached


async def test_enrich_ipinfo_is_cached(tmp_path, monkeypatch):
    cache = _fresh_cache(tmp_path, monkeypatch)
    calls = {"n": 0}

    class _C:
        async def get(self, url, **kw):
            calls["n"] += 1
            return _FakeResp(200, {"org": "AS1 Acme", "country": "US"})
    await enrich.enrich_ipinfo(_C(), "1.1.1.1", None)
    got = await enrich.enrich_ipinfo(_C(), "1.1.1.1", None)
    assert got["org"] == "AS1 Acme"
    assert calls["n"] == 1                               # second lookup served from cache


def test_summarize_entry_points_poc_bump_raises_aggregate_severity():
    # Both CVEs are medium-tier on raw CVSS alone (neither reaches the 7.0
    # "high" threshold); the PoC bump should raise the host's overall severity
    # to "high" even though max_cvss stays in medium range.
    h = Host("legacy.target.example", nvd_cves=[
        {"id": "CVE-2024-A", "cvss": 5.0, "desc": "Medium, no PoC"},
        {"id": "CVE-2024-B", "cvss": 4.5, "desc": "Medium but has a public PoC",
         "poc": [{"url": "https://github.com/x/poc", "stars": 3}]},
    ])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    assert eps[0]["severity"] == "high"


# --------------------------------------------------------------------------- #
# Intel: buckets + Cloudflare
# --------------------------------------------------------------------------- #
def test_bucket_candidates_permutation():
    c = intel.bucket_candidates(["acme"])
    assert "acme" in c and "acme-backups" in c
    assert all(" " not in name for name in c)          # valid bucket names


_S3_LISTING = """<?xml version="1.0"?>
<ListBucketResult><Name>acme</Name><IsTruncated>false</IsTruncated>
<Contents><Key>logo.png</Key><Size>2048</Size></Contents>
<Contents><Key>backups/db.sql</Key><Size>1048576</Size></Contents>
<Contents><Key>.env</Key><Size>512</Size></Contents>
<Contents><Key>assets/</Key><Size>0</Size></Contents>
</ListBucketResult>"""

_AZURE_LISTING = """<?xml version="1.0"?>
<EnumerationResults><Blobs>
<Blob><Name>report.pdf</Name><Properties><Content-Length>4096</Content-Length></Properties></Blob>
<Blob><Name>id_rsa</Name><Properties><Content-Length>1675</Content-Length></Properties></Blob>
</Blobs><NextMarker>abc</NextMarker></EnumerationResults>"""


def test_parse_bucket_listing_s3_keys_sizes_and_interesting():
    out = intel._parse_bucket_listing("s3", "acme", _S3_LISTING)
    keys = [o["key"] for o in out["objects"]]
    assert keys == ["logo.png", "backups/db.sql", ".env"]   # folder placeholder skipped
    assert out["object_count"] == 3
    assert out["bytes"] == 2048 + 1048576 + 512
    assert out["truncated"] is False
    # .sql dump and .env are sensitive; a logo is not
    assert sorted(o["key"] for o in out["interesting"]) == [".env", "backups/db.sql"]


def test_parse_bucket_listing_azure_shape_and_truncation():
    out = intel._parse_bucket_listing("azure", "acme", _AZURE_LISTING)
    assert [o["key"] for o in out["objects"]] == ["report.pdf", "id_rsa"]
    assert out["truncated"] is True                        # NextMarker present
    assert any(o["key"] == "id_rsa" for o in out["interesting"])
    assert out["objects"][1]["size"] == 1675


def test_interesting_object_matches_variant_suffix_forms_not_static_assets():
    """The highest-value keys in the wild are variant forms (.env.production,
    db.sql.gz, config.yml.bak) — anchoring strictly to end-of-string misses
    exactly those. Static assets must not be flagged."""
    sensitive = [".env", ".env.production", ".env.local", "db/prod.sql", "db.sql.gz",
                 "config.yml.bak", "settings.ini.old", "id_rsa", "terraform.tfstate",
                 ".git/config", "creds/password.txt", "backups/2024.zip",
                 ".aws/credentials", "web.config", "users.csv"]
    benign = ["img/logo.png", "css/main.css", "index.html", "fonts/roboto.woff2",
              "video/intro.mp4", "README.md", "favicon.ico"]
    for key in sensitive:
        assert intel._INTERESTING_OBJECT_RE.search(key), f"{key} should be flagged"
    for key in benign:
        assert not intel._INTERESTING_OBJECT_RE.search(key), f"{key} should NOT be flagged"


def test_parse_bucket_listing_malformed_body_is_empty_not_raising():
    out = intel._parse_bucket_listing("s3", "acme", "<html>nope</html>")
    assert out["object_count"] == 0 and out["objects"] == [] and out["interesting"] == []


def test_parse_bucket_listing_decodes_xml_escaped_keys():
    """The listing is XML, so `R&D.sql` arrives as `R&amp;D.sql`. Keeping the
    escaped text would percent-encode the escape itself into the link
    (`R%26amp%3BD.sql` — a 404), print the wrong key as evidence, and run the
    interesting-key regex against text the bucket doesn't actually contain."""
    body = ("<ListBucketResult>"
            "<Contents><Key>R&amp;D.sql</Key><Size>10</Size></Contents>"
            "</ListBucketResult>")
    out = intel._parse_bucket_listing("s3", "acme", body)
    obj = out["objects"][0]
    assert obj["key"] == "R&D.sql"                       # decoded evidence
    assert obj["url"] == "https://acme.s3.amazonaws.com/R%26D.sql"
    assert "amp" not in obj["url"]                       # the escape is gone, not encoded
    assert obj["interesting"] is True                    # .sql still classified


def test_parse_bucket_listing_decodes_entities_without_double_decoding():
    """All five XML entities plus numeric forms decode; an already-plain key is
    untouched; and a key whose real name contains `&amp;` decodes exactly one
    level (`&amp;amp;` -> `&amp;`), never two."""
    body = ("<ListBucketResult>"
            "<Contents><Key>a&lt;b&gt;c.env</Key></Contents>"
            "<Contents><Key>say&quot;hi&quot;.bak</Key></Contents>"
            "<Contents><Key>it&#39;s&#32;mine.sql</Key></Contents>"
            "<Contents><Key>literal&amp;amp;entity.ini</Key></Contents>"
            "<Contents><Key>plain-file.yml</Key></Contents>"
            "</ListBucketResult>")
    keys = [o["key"] for o in intel._parse_bucket_listing("s3", "acme", body)["objects"]]
    assert keys == ["a<b>c.env", 'say"hi".bak', "it's mine.sql",
                    "literal&amp;entity.ini", "plain-file.yml"]


def test_parse_bucket_listing_decodes_azure_name_keys():
    """Azure's <Name> path shares the decode — same escaping, same consequence."""
    body = ("<EnumerationResults><Blobs><Blob><Name>Q&amp;A/id_rsa</Name>"
            "<Properties><Content-Length>1675</Content-Length></Properties>"
            "</Blob></Blobs></EnumerationResults>")
    obj = intel._parse_bucket_listing("azure", "acme", body)["objects"][0]
    assert obj["key"] == "Q&A/id_rsa"
    assert obj["url"] == "https://acme.blob.core.windows.net/Q%26A/id_rsa"
    assert obj["interesting"] is True


def test_parse_bucket_listing_entity_can_hide_a_sensitive_suffix():
    """Regression for the classification half of the bug: with the escape left in
    place, `&#46;` masks the extension and the key reads as benign."""
    body = ("<ListBucketResult><Contents><Key>prod&#46;sql</Key></Contents>"
            "</ListBucketResult>")
    out = intel._parse_bucket_listing("s3", "acme", body)
    assert out["objects"][0]["key"] == "prod.sql"
    assert [o["key"] for o in out["interesting"]] == ["prod.sql"]


def test_bucket_object_url_per_provider_and_quoting():
    assert intel._bucket_object_url("s3", "acme", "a/b.txt") == \
        "https://acme.s3.amazonaws.com/a/b.txt"
    assert intel._bucket_object_url("gcs", "acme", "a/b.txt") == \
        "https://storage.googleapis.com/acme/a/b.txt"
    assert intel._bucket_object_url("azure", "acme", "a/b.txt") == \
        "https://acme.blob.core.windows.net/a/b.txt"
    # spaces must be escaped so the link is usable
    assert "%20" in intel._bucket_object_url("s3", "acme", "my file.txt")


async def test_bucket_enum_attaches_objects_for_public_and_not_for_403():
    async def fake_get(url, timeout=None):
        if url.startswith("https://acme.s3.amazonaws.com"):
            return _FakeRespText(200, _S3_LISTING)
        return _FakeRespText(403, "denied")
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await intel.bucket_enum(client, ["acme"])
    public = [b for b in out if b["public"]]
    private = [b for b in out if not b["public"]]
    assert public and public[0]["object_count"] == 3
    assert any(o["key"] == ".env" for o in public[0]["interesting"])
    # non-public entries keep the original shape — no object fields bolted on
    assert private and "objects" not in private[0]


def test_summarize_entry_points_public_bucket_lists_sensitive_objects():
    buckets = [{"name": "acme", "provider": "s3", "url": "https://acme.s3.amazonaws.com",
                "status": 200, "public": True, "object_count": 3, "truncated": False,
                "interesting": [{"key": ".env", "url": "u", "size": 5, "interesting": True}],
                "objects": []}]
    eps = intel.summarize_entry_points([], {}, buckets, {}, [], [])
    assert len(eps) == 1
    ep = eps[0]
    assert ep["type"] == "public-bucket"
    assert ep["severity"] == "critical"          # sensitive objects present
    assert "3 object(s)" in ep["summary"] and ".env" in ep["summary"]


def test_summarize_entry_points_public_bucket_without_objects_stays_high():
    buckets = [{"name": "acme", "provider": "s3", "url": "u", "status": 200, "public": True}]
    eps = intel.summarize_entry_points([], {}, buckets, {}, [], [])
    assert eps[0]["severity"] == "high"          # backward compatible, no object data


def test_in_cf_range_membership():
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    assert intel.in_cf("104.16.5.5", nets) is True      # Cloudflare edge
    assert intel.in_cf("8.8.8.8", nets) is False        # Google DNS


# --------------------------------------------------------------------------- #
# Domain registration (WHOIS via RDAP)
# --------------------------------------------------------------------------- #
_EXAMPLE_COM_RDAP = {
    "status": ["client delete prohibited", "client transfer prohibited"],
    "entities": [{"roles": ["registrar"],
                 "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                          ["fn", {}, "text", "RESERVED-IANA"]]]}],
    "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
              {"eventAction": "expiration", "eventDate": "2026-08-13T04:00:00Z"},
              {"eventAction": "last changed", "eventDate": "2026-01-16T18:26:50Z"}],
    "nameservers": [{"ldhName": "ELLIOTT.NS.CLOUDFLARE.COM"}, {"ldhName": "HERA.NS.CLOUDFLARE.COM"}],
}


def test_parse_rdap_extracts_registrar_dates_nameservers_status():
    out = intel._parse_rdap(_EXAMPLE_COM_RDAP)
    assert out["registrar"] == "RESERVED-IANA"
    assert out["created"] == "1995-08-14T04:00:00Z"
    assert out["expires"] == "2026-08-13T04:00:00Z"
    assert out["last_changed"] == "2026-01-16T18:26:50Z"
    assert out["nameservers"] == ["elliott.ns.cloudflare.com", "hera.ns.cloudflare.com"]
    assert len(out["status"]) == 2


def test_parse_rdap_handles_missing_fields_gracefully():
    out = intel._parse_rdap({})
    assert out == {"registrar": None, "created": None, "expires": None,
                   "last_changed": None, "nameservers": [], "status": [],
                   "registrant_name": None, "registrant_org": None,
                   "privacy_protected": None, "privacy_provider": None}


def test_rdap_entity_name_returns_none_when_no_fn_field():
    assert intel._rdap_entity_name({"vcardArray": ["vcard", [["version", {}, "text", "4.0"]]]}) is None
    assert intel._rdap_entity_name({}) is None


def test_parse_rdap_no_registrant_entity_leaves_privacy_unknown():
    # thin-registry response (e.g. registry-level .com via Verisign) — no
    # registrant entity at all, distinct from "confirmed not protected"
    out = intel._parse_rdap(_EXAMPLE_COM_RDAP)
    assert out["registrant_name"] is None
    assert out["privacy_protected"] is None


def test_parse_rdap_detects_privacy_via_redacted_conformance_extension():
    data = {
        "rdapConformance": ["rdap_level_0", "redacted"],
        "entities": [{"roles": ["registrant"],
                     "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                              ["fn", {}, "text", ""],
                                              ["org", {}, "text",
                                               "Privacy service provided by Withheld for Privacy ehf"]]]}],
    }
    out = intel._parse_rdap(data)
    assert out["privacy_protected"] is True
    assert out["privacy_provider"] == "Privacy service provided by Withheld for Privacy ehf"


def test_parse_rdap_detects_privacy_via_org_keyword_without_conformance_flag():
    data = {"entities": [{"roles": ["registrant"],
                         "vcardArray": ["vcard", [["fn", {}, "text", "Domain Admin"],
                                                  ["org", {}, "text", "WhoisGuard Protected"]]]}]}
    out = intel._parse_rdap(data)
    assert out["privacy_protected"] is True
    assert out["privacy_provider"] == "WhoisGuard Protected"


def test_parse_rdap_real_disclosed_registrant_not_flagged_private():
    data = {"entities": [{"roles": ["registrant"],
                         "vcardArray": ["vcard", [["fn", {}, "text", "Jane Doe"],
                                                  ["org", {}, "text", "Acme Corp"]]]}]}
    out = intel._parse_rdap(data)
    assert out["privacy_protected"] is False
    assert out["registrant_name"] == "Jane Doe"
    assert out["registrant_org"] == "Acme Corp"
    assert out["privacy_provider"] is None


def test_rdap_referral_link_finds_related_rdap_url():
    data = {"links": [{"rel": "self", "type": "application/rdap+json", "href": "https://registry/x"},
                      {"rel": "related", "type": "application/rdap+json", "href": "https://registrar/x"}]}
    assert intel._rdap_referral_link(data) == "https://registrar/x"
    assert intel._rdap_referral_link({}) is None


async def test_rdap_lookup_follows_registrar_referral_when_registry_has_no_registrant():
    registry_resp = {**_EXAMPLE_COM_RDAP,
                     "links": [{"rel": "related", "type": "application/rdap+json",
                                "href": "https://rdap.registrar.example/domain/target.example"}]}
    registrar_resp = {
        "rdapConformance": ["redacted"],
        "entities": [{"roles": ["registrant"],
                     "vcardArray": ["vcard", [["fn", {}, "text", ""],
                                              ["org", {}, "text", "Privacy service"]]]}],
    }
    calls = []

    async def fake_get(url, timeout=None, follow_redirects=None):
        calls.append(url)
        if "registrar.example" in url:
            return _FakeResp(200, registrar_resp)
        return _FakeResp(200, registry_resp)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await intel.rdap_lookup(client, "target.example")
    assert len(calls) == 2                                # followed the referral
    assert out["registrar"] == "RESERVED-IANA"            # kept from the registry response
    assert out["privacy_protected"] is True                # filled in from the referral
    assert out["privacy_provider"] == "Privacy service"


async def test_rdap_lookup_no_referral_link_skips_second_hop():
    async def fake_get(url, timeout=None, follow_redirects=None):
        return _FakeResp(200, _EXAMPLE_COM_RDAP)          # no "links" -> no referral
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await intel.rdap_lookup(client, "example.com")
    assert out["privacy_protected"] is None


# --------------------------------------------------------------------------- #
# Classic WHOIS (port 43) fallback — for TLDs with no RDAP service at all
# --------------------------------------------------------------------------- #
class _FakeWhoisReader:
    """Fake asyncio StreamReader — serves canned bytes, naturally exhausting
    (returns b"") once consumed, so both .read(-1) (whole buffer) and
    chunked .read(n) call patterns terminate correctly."""
    def __init__(self, data: bytes):
        self._data = data
        self._pos = 0

    async def read(self, n=-1):
        if self._pos >= len(self._data):
            return b""
        end = len(self._data) if n == -1 else self._pos + n
        chunk = self._data[self._pos:end]
        self._pos = end
        return chunk


class _FakeWhoisWriter:
    def __init__(self):
        self.written = b""
        self.closed = False

    def write(self, data):
        self.written += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True


_REAL_IO_WHOIS_SAMPLE = """Domain Name: nic.io
Registry Domain ID: REDACTED
Registrar WHOIS Server: whois.identitydigital.services
Registrar URL: https://identity.digital
Updated Date: 2024-09-23T15:51:12Z
Creation Date: 2003-09-15T11:13:53Z
Registry Expiry Date: 2027-05-01T00:00:02Z
Registrar: Registry Operator acts as Registrar (9999)
Registrar IANA ID: 9999
Registrar Abuse Contact Email: abuse@identity.digital
Registrar Abuse Contact Phone: +1.6664447777
Domain Status: serverDeleteProhibited
Domain Status: serverTransferProhibited
Domain Status: serverUpdateProhibited
Name Server: NS1.EXAMPLE.COM
Name Server: NS2.EXAMPLE.COM
"""

_RIPE_STYLE_WHOIS_SAMPLE = """% This is a RIPE-style whois server.
domain: example.fr
status: active
registrar: Example Registrar SAS
Expiry Date: 2027-03-01T00:00:00Z
created: 2015-03-01T00:00:00Z
last-update: 2025-01-01T00:00:00Z
nserver: ns1.example.fr
nserver: ns2.example.fr
Registrant Organization: REDACTED FOR PRIVACY
Registrant Name: REDACTED FOR PRIVACY
"""


def test_parse_whois43_extracts_real_captured_io_registry_format():
    # captured from a real .io registry WHOIS response — regression-guards
    # against "Registrar WHOIS Server:"/"Registrar Abuse..."/etc. false-
    # matching the "registrar:" pattern (re.match anchors at line start,
    # so only a line literally starting with "Registrar:" matches).
    out = intel._parse_whois43(_REAL_IO_WHOIS_SAMPLE)
    assert out["registrar"] == "Registry Operator acts as Registrar (9999)"
    assert out["created"] == "2003-09-15T11:13:53Z"
    assert out["expires"] == "2027-05-01T00:00:02Z"
    assert out["last_changed"] == "2024-09-23T15:51:12Z"
    assert out["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert out["status"] == ["serverDeleteProhibited", "serverTransferProhibited",
                             "serverUpdateProhibited"]


def test_parse_whois43_ripe_style_lowercase_labels_and_privacy_redaction():
    out = intel._parse_whois43(_RIPE_STYLE_WHOIS_SAMPLE)
    assert out["registrar"] == "Example Registrar SAS"
    assert out["created"] == "2015-03-01T00:00:00Z"
    assert out["expires"] == "2027-03-01T00:00:00Z"
    assert out["last_changed"] == "2025-01-01T00:00:00Z"
    assert out["nameservers"] == ["ns1.example.fr", "ns2.example.fr"]
    assert out["privacy_protected"] is True
    assert out["registrant_org"] == "REDACTED FOR PRIVACY"


def test_parse_whois43_empty_text_returns_default_shape():
    assert intel._parse_whois43("") == intel.empty_whois_entry()
    assert intel._parse_whois43(None) == intel.empty_whois_entry()


async def test_iana_whois_referral_extracts_server(monkeypatch):
    reader = _FakeWhoisReader(b"whois: whois.identitydigital.services\r\nstatus: active\r\n")
    writer = _FakeWhoisWriter()

    async def fake_open_connection(host, port):
        assert host == "whois.iana.org" and port == 43
        return reader, writer
    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    server = await intel._iana_whois_referral("io")
    assert server == "whois.identitydigital.services"
    assert writer.written == b"io\r\n"
    assert writer.closed is True


async def test_iana_whois_referral_returns_none_when_no_whois_line(monkeypatch):
    async def fake_open_connection(host, port):
        return _FakeWhoisReader(b"status: legacy\r\n"), _FakeWhoisWriter()
    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    assert await intel._iana_whois_referral("zz") is None


async def test_iana_whois_referral_returns_none_on_connection_failure(monkeypatch):
    async def fake_open_connection(host, port):
        raise OSError("network unreachable")
    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    assert await intel._iana_whois_referral("io") is None


async def test_whois43_query_sends_domain_and_accumulates_chunks(monkeypatch):
    reader = _FakeWhoisReader(b"Domain Name: X.IO\r\nRegistrar: Test\r\n")
    writer = _FakeWhoisWriter()

    async def fake_open_connection(host, port):
        assert host == "whois.example.io" and port == 43
        return reader, writer
    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)

    text = await intel._whois43_query("whois.example.io", "x.io")
    assert "Registrar: Test" in text
    assert writer.written == b"x.io\r\n"
    assert writer.closed is True


async def test_whois43_query_returns_none_on_failure(monkeypatch):
    async def fake_open_connection(host, port):
        raise OSError("connection refused")
    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    assert await intel._whois43_query("whois.example.io", "x.io") is None


async def test_whois43_lookup_full_flow(monkeypatch):
    async def fake_referral(tld):
        assert tld == "io"
        return "whois.identitydigital.services"

    async def fake_query(server, domain):
        assert server == "whois.identitydigital.services" and domain == "x.io"
        return "Registrar: Test Registrar\r\nCreation Date: 2020-01-01T00:00:00Z\r\n"
    monkeypatch.setattr(intel, "_iana_whois_referral", fake_referral)
    monkeypatch.setattr(intel, "_whois43_query", fake_query)

    out = await intel.whois43_lookup("x.io")
    assert out["registrar"] == "Test Registrar"


async def test_whois43_lookup_empty_when_no_referral(monkeypatch):
    async def fake_referral(tld):
        return None
    monkeypatch.setattr(intel, "_iana_whois_referral", fake_referral)
    assert await intel.whois43_lookup("x.zz") == {}


async def test_whois43_lookup_empty_when_nothing_useful_parsed(monkeypatch):
    async def fake_referral(tld):
        return "whois.example"

    async def fake_query(server, domain):
        return "% no useful data here\r\n"
    monkeypatch.setattr(intel, "_iana_whois_referral", fake_referral)
    monkeypatch.setattr(intel, "_whois43_query", fake_query)
    assert await intel.whois43_lookup("x.zz") == {}


async def test_whois_lookup_uses_rdap_only_when_registrar_present(monkeypatch):
    async def fake_rdap(client, domain):
        return {**intel.empty_whois_entry(), "registrar": "RDAP Registrar"}
    called = []

    async def fake_whois43(domain):
        called.append(domain)
        return {}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    out = await intel.whois_lookup(None, "target.example")
    assert out["registrar"] == "RDAP Registrar"
    assert out["source"] == "rdap"
    assert called == []                      # whois43 not needed, never called


async def test_whois_lookup_falls_back_to_whois43_when_rdap_empty(monkeypatch):
    async def fake_rdap(client, domain):
        return {}

    async def fake_whois43(domain):
        return {**intel.empty_whois_entry(), "registrar": "WHOIS43 Registrar"}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    out = await intel.whois_lookup(None, "x.io")
    assert out["registrar"] == "WHOIS43 Registrar"
    assert out["source"] == "whois43"


async def test_whois_lookup_merges_rdap_and_whois43_preferring_rdap_values(monkeypatch):
    # RDAP has dates/nameservers but no registrar; whois43 fills registrar
    # only — RDAP's existing values must not be clobbered by whois43's.
    async def fake_rdap(client, domain):
        return {**intel.empty_whois_entry(), "created": "2020-01-01T00:00:00Z",
               "nameservers": ["ns1.target.example"]}

    async def fake_whois43(domain):
        return {**intel.empty_whois_entry(), "registrar": "WHOIS43 Registrar",
               "created": "SHOULD-NOT-OVERRIDE-RDAP"}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    out = await intel.whois_lookup(None, "target.example")
    assert out["registrar"] == "WHOIS43 Registrar"
    assert out["created"] == "2020-01-01T00:00:00Z"
    assert out["nameservers"] == ["ns1.target.example"]
    assert out["source"] == "rdap+whois43"


async def test_whois_lookup_empty_entry_with_none_source_when_both_fail(monkeypatch):
    async def fake_rdap(client, domain):
        return {}

    async def fake_whois43(domain):
        return {}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    out = await intel.whois_lookup(None, "x.zz")
    assert out["registrar"] is None
    assert out["source"] is None


async def test_whois_lookup_falls_back_to_vt_whois_when_rdap_and_whois43_both_empty(monkeypatch):
    # The scenario that motivated this tier: raw TCP/port 43 is blocked
    # outright in some sandboxed execution environments, so whois43_lookup
    # comes back empty no matter the TLD — VT's own HTTPS-fetched mirror
    # is the only remaining source that can actually reach the network.
    async def fake_rdap(client, domain):
        return {}

    async def fake_whois43(domain):
        return {}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    vt_text = "Domain Name: X.IO\r\nRegistrar: VT-Sourced Registrar\r\nCreation Date: 2015-05-05T00:00:00Z\r\n"
    out = await intel.whois_lookup(None, "x.io", vt_whois_text=vt_text)
    assert out["registrar"] == "VT-Sourced Registrar"
    assert out["created"] == "2015-05-05T00:00:00Z"
    assert out["source"] == "vt-whois"


async def test_whois_lookup_vt_whois_not_consulted_when_whois43_already_found_registrar(monkeypatch):
    async def fake_rdap(client, domain):
        return {}

    async def fake_whois43(domain):
        return {**intel.empty_whois_entry(), "registrar": "WHOIS43 Registrar"}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    vt_text = "Registrar: Should Not Be Used\r\n"
    out = await intel.whois_lookup(None, "x.io", vt_whois_text=vt_text)
    assert out["registrar"] == "WHOIS43 Registrar"
    assert out["source"] == "whois43"


async def test_whois_lookup_vt_whois_ignored_when_it_parses_to_nothing_useful(monkeypatch):
    async def fake_rdap(client, domain):
        return {}

    async def fake_whois43(domain):
        return {}
    monkeypatch.setattr(intel, "rdap_lookup", fake_rdap)
    monkeypatch.setattr(intel, "whois43_lookup", fake_whois43)

    out = await intel.whois_lookup(None, "x.zz", vt_whois_text="% no useful fields in here\r\n")
    assert out["registrar"] is None
    assert out["source"] is None


def test_domain_expiring_soon():
    from datetime import datetime, timezone, timedelta
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()
    far = (datetime.now(timezone.utc) + timedelta(days=365)).isoformat()
    assert intel.domain_expiring_soon(soon) is True
    assert intel.domain_expiring_soon(far) is False
    assert intel.domain_expiring_soon(None) is False
    assert intel.domain_expiring_soon("not-a-date") is False


async def test_rdap_lookup_returns_empty_dict_on_404(monkeypatch):
    async def fake_get(url, timeout=None, follow_redirects=None):
        return _FakeResp(404)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await intel.rdap_lookup(client, "nonexistent-domain-xyz.test")
    assert out == {}


async def test_rdap_lookup_parses_200_response():
    async def fake_get(url, timeout=None, follow_redirects=None):
        assert follow_redirects is True   # rdap.org redirects to the authoritative registry
        return _FakeResp(200, _EXAMPLE_COM_RDAP)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await intel.rdap_lookup(client, "example.com")
    assert out["registrar"] == "RESERVED-IANA"


# --------------------------------------------------------------------------- #
# DNS records + mail infrastructure identification
# --------------------------------------------------------------------------- #
class _FakeMXRecord:
    def __init__(self, host, preference=10):
        self.exchange = host + "."
        self.preference = preference


class _FakeTXTRecord:
    def __init__(self, text):
        self.strings = [text.encode()]


class _FakeSOARecord:
    def __init__(self, mname):
        self.mname = mname + "."


class _FakeDNSResolver:
    """Generic fake resolver keyed by (name, rtype); raises (like a real
    NXDOMAIN/timeout) for anything not explicitly configured, so callers
    exercise the same try/except-per-record-type path as production."""
    def __init__(self, answers):
        self._answers = answers

    async def resolve(self, name, rtype):
        key = (name, rtype)
        if key not in self._answers:
            raise Exception(f"no answer for {name} {rtype}")
        return self._answers[key]


async def test_dns_lookup_parses_all_record_types(monkeypatch):
    answers = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "AAAA"): ["2606:2800:220:1:248:1893:25c8:1946"],
        ("example.com", "MX"): [_FakeMXRecord("mail.example.com", 10)],
        ("example.com", "NS"): ["a.iana-servers.net.", "b.iana-servers.net."],
        ("example.com", "TXT"): [_FakeTXTRecord("v=spf1 -all")],
        ("example.com", "SOA"): [_FakeSOARecord("a.iana-servers.net")],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.dns_lookup("example.com", None)
    assert out["a"] == ["93.184.216.34"]
    assert out["aaaa"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert out["mx"] == [{"priority": 10, "host": "mail.example.com"}]
    assert out["ns"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert out["txt"] == ["v=spf1 -all"]
    assert out["soa"] == "a.iana-servers.net"


async def test_dns_lookup_missing_records_default_empty(monkeypatch):
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver({}))
    out = await intel.dns_lookup("nx.test", None)
    assert out == {"a": [], "aaaa": [], "mx": [], "ns": [], "txt": [], "soa": None}


# --------------------------------------------------------------------------- #
# Email security posture — full SPF/DKIM/DMARC records + parsed analysis
# --------------------------------------------------------------------------- #
def test_parse_spf_extracts_mechanisms_and_qualifier():
    sp = intel.parse_spf("v=spf1 include:_spf.google.com ip4:1.2.3.0/24 a mx ~all")
    assert sp["all_qualifier"] == "~"
    assert sp["includes"] == ["_spf.google.com"]
    assert sp["ip4"] == ["1.2.3.0/24"]
    # include + a + mx each cost a DNS lookup; ip4 and all do not
    assert sp["lookup_count"] == 3
    assert sp["exceeds_lookup_limit"] is False


def test_parse_spf_flags_lookup_limit_overflow_and_ptr():
    rec = "v=spf1 " + " ".join(f"include:s{i}.test" for i in range(11)) + " ptr -all"
    sp = intel.parse_spf(rec)
    assert sp["lookup_count"] > intel.SPF_MAX_LOOKUPS
    assert sp["exceeds_lookup_limit"] is True
    assert sp["ptr"] is True
    assert sp["all_qualifier"] == "-"


def test_parse_spf_handles_none_and_redirect():
    assert intel.parse_spf(None)["mechanisms"] == []
    assert intel.parse_spf("v=spf1 redirect=_spf.other.test")["redirect"] == "_spf.other.test"


def test_parse_dmarc_tag_values():
    dp = intel.parse_dmarc("v=DMARC1; p=reject; sp=none; pct=50; "
                           "rua=mailto:a@x.test,mailto:b@x.test; adkim=s")
    assert dp["p"] == "reject" and dp["sp"] == "none"
    assert dp["pct"] == 50
    assert dp["rua"] == ["mailto:a@x.test", "mailto:b@x.test"]
    assert dp["adkim"] == "s"
    assert intel.parse_dmarc(None)["p"] is None


async def test_email_security_keeps_full_records_and_dkim_selector(monkeypatch):
    spf = "v=spf1 include:_spf.google.com ~all"
    dmarc = "v=DMARC1; p=reject; rua=mailto:d@x.test"
    dkim = "v=DKIM1; k=rsa; p=MIIBIjANBg"
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord(spf)],
        # The include must resolve for the lookup budget to be a complete count;
        # an unresolvable include is a separate case, covered by its own test.
        ("_spf.google.com", "TXT"): [_FakeTXTRecord("v=spf1 ip4:1.2.3.0/24 -all")],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord(dmarc)],
        ("google._domainkey.x.test", "TXT"): [_FakeTXTRecord(dkim)],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    # Verbatim records must survive to the report, not just a grade.
    assert out["spf"] == spf
    assert out["dmarc"] == dmarc
    assert out["dkim"] is True
    assert out["dkim_selector"] == "google"      # names which selector matched
    assert out["dkim_record"] == dkim
    assert out["spf_parsed"]["includes"] == ["_spf.google.com"]
    # 1 lookup for the include; the target adds none, so the budget is clean.
    assert out["spf_parsed"]["lookup_count"] == 1
    assert out["spf_parsed"]["lookup_count_complete"] is True
    assert out["dmarc_parsed"]["p"] == "reject"
    assert out["grade"] == "PASS" and out["issues"] == []


async def test_email_security_flags_spf_softfail_and_records_dane(monkeypatch):
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 ip4:1.2.3.4 ~all")],
        ("x.test", "MX"): [_FakeMXRecord("mail.x.test", 10)],
        ("_25._tcp.mail.x.test", "TLSA"): [object()],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    # Grade-neutral advisory, not a graded issue (~all is common/deliberate).
    assert any("~all (softfail)" in n for n in out["notes"])
    assert not any("softfail" in i for i in out["issues"])
    assert out["dane"] is True and out["dane_mx"] == ["mail.x.test"]


async def test_email_security_no_softfail_note_on_hardfail_and_dane_absent(monkeypatch):
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 ip4:1.2.3.4 -all")],
        ("x.test", "MX"): [_FakeMXRecord("mail.x.test", 10)],   # no TLSA configured
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    assert not any("softfail" in i for i in out["issues"])
    assert out["dane"] is False and out["dane_mx"] == []


def test_mx_banner_suggestion_only_for_self_hosted_mx():
    assert intel.mx_banner_suggestion([{"host": "aspmx.l.google.com", "provider": "Google"}]) is None
    s = intel.mx_banner_suggestion([{"host": "mail.corp.test", "provider": None}])
    assert s and "mail.corp.test" in s and "SMTP banner" in s
    # RFC 7505 null MX (MX 0 .) -> empty host, no provider: the domain accepts
    # no mail, so it must not be treated as a self-hosted banner-grab target.
    assert intel.mx_banner_suggestion([{"host": "", "provider": None}]) is None


def test_parse_spf_marks_its_lookup_count_incomplete_when_the_record_delegates():
    """parse_spf is deliberately I/O-free, so its count covers only the apex
    record. That is the complete figure when nothing delegates, and a lower bound
    the moment an include:/redirect= appears — the flag says which."""
    sp = intel.parse_spf("v=spf1 a mx ip4:1.2.3.4 -all")
    assert sp["lookup_count"] == 2
    assert sp["lookup_count_complete"] is True           # nothing to expand
    sp = intel.parse_spf("v=spf1 include:x.test -all")
    assert sp["top_level_lookup_count"] == 1
    assert sp["lookup_count_complete"] is False          # include: not expanded
    assert intel.parse_spf("v=spf1 redirect=y.test")["lookup_count_complete"] is False


def _spf_zone_txt(zone, fail=(), calls=None):
    """Stand-in for email_security's TXT helper: (records, failed) per name."""
    async def txt(name):
        norm = name.lower().rstrip(".")
        if calls is not None:
            calls.append(norm)
        if norm in fail:
            return [], True
        rec = zone.get(norm)
        return ([rec] if rec else []), False
    return txt


# Top-level costs 2 lookups; expansion costs 12 — the shape of a real permerror.
_SPF_OVERFLOW_ZONE = {
    "b.test": "v=spf1 a mx include:d.test -all",         # 3
    "c.test": "v=spf1 a mx exists:e.test -all",          # 3
    "d.test": "v=spf1 a mx a:m1.test a:m2.test -all",    # 4
}
_SPF_OVERFLOW_ROOT = "v=spf1 include:b.test include:c.test -all"


async def test_spf_lookup_count_expands_includes_past_the_limit():
    """The finding this exists for: a record that looks compliant at the top level
    but blows RFC 7208 §4.6.4's budget once includes are evaluated."""
    assert intel.parse_spf(_SPF_OVERFLOW_ROOT)["lookup_count"] == 2   # under 10 alone
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        _SPF_OVERFLOW_ROOT, _spf_zone_txt(_SPF_OVERFLOW_ZONE))
    assert exceeded is True
    assert count > intel.SPF_MAX_LOOKUPS


async def test_spf_lookup_count_counts_a_compliant_tree_exactly():
    zone = {"b.test": "v=spf1 a mx -all"}                # 2
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 include:b.test ip4:1.2.3.4 -all", _spf_zone_txt(zone))
    assert (count, complete, exceeded) == (3, True, False)   # 1 include + a + mx


async def test_spf_lookup_count_terminates_on_an_include_cycle():
    """A self-referential include must end, not loop: every hop costs a counted
    lookup, so the budget check is what bounds the walk. The per-domain cache also
    keeps it to a single DNS query."""
    calls = []
    zone = {"a.test": "v=spf1 include:a.test -all"}
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        zone["a.test"], _spf_zone_txt(zone, calls=calls))
    assert exceeded is True
    assert count <= intel.SPF_MAX_LOOKUPS + 1            # stopped as soon as it passed
    assert calls == ["a.test"]                           # cached, queried once


async def test_spf_lookup_count_stops_querying_once_over_the_limit():
    """Expansion must not fan out through a pathological record: once the count
    passes the cap the verdict is settled, so the walk stops."""
    calls = []
    zone = {f"s{i}.test": "v=spf1 " + " ".join(f"include:n{i}{j}.test" for j in range(9))
            for i in range(9)}
    zone.update({f"n{i}{j}.test": "v=spf1 a mx -all" for i in range(9) for j in range(9)})
    root = "v=spf1 " + " ".join(f"include:s{i}.test" for i in range(9))
    count, complete, exceeded, unusable = await intel.spf_lookup_count(root, _spf_zone_txt(zone, calls=calls))
    assert exceeded is True
    # Every queued target came from a counted lookup, so queries stay bounded by
    # the budget rather than by the size of the tree (81+ records here).
    assert len(calls) <= intel.SPF_MAX_LOOKUPS + 1


async def test_spf_lookup_count_reports_incomplete_rather_than_guessing():
    """A failed lookup inside an include must not be silently treated as zero
    further lookups — that would claim compliance we cannot verify."""
    zone = {"b.test": "v=spf1 a mx -all"}
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 include:b.test include:gone.test -all",
        _spf_zone_txt(zone, fail={"gone.test"}))
    assert complete is False
    assert exceeded is False                             # not confirmed over the limit
    assert count == 4                                    # 2 includes + a + mx


async def test_spf_lookup_count_handles_missing_target_record_and_no_spf():
    """An include: pointing at a domain with no SPF is a permerror in its own
    right, but the lookup still counted and there is nothing to expand."""
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 include:empty.test -all", _spf_zone_txt({}))
    assert (count, complete, exceeded) == (1, True, False)
    # It used to be skipped silently; now it is reported for diagnosis.
    assert unusable == {"empty.test": ("include", "no_spf_record")}
    assert await intel.spf_lookup_count(None, _spf_zone_txt({})) == (0, True, False, {})


async def test_spf_lookup_count_separates_unusable_from_unreachable_includes():
    """A target that answers with no SPF and one whose lookup failed are both
    unusable, but for different reasons the caller has to tell apart."""
    zone = {"ok.test": "v=spf1 -all"}
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 include:ok.test include:empty.test include:broken.test -all",
        _spf_zone_txt(zone, fail={"broken.test"}))
    assert unusable == {"empty.test": ("include", "no_spf_record"),
                        "broken.test": ("include", "lookup_failed")}
    assert complete is False                    # the failed lookup is not hidden


async def test_spf_lookup_count_follows_redirect():
    zone = {"r.test": "v=spf1 a mx a:x.test -all"}        # 3, plus the redirect itself
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 redirect=r.test", _spf_zone_txt(zone))
    assert (count, complete, exceeded) == (4, True, False)


async def test_spf_lookup_count_records_which_mechanism_broke():
    """A record can reach a dead target through either mechanism, and the two are
    fixed in different places — so which one found it is reported, not guessed."""
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 redirect=dead.test", _spf_zone_txt({}))
    assert unusable == {"dead.test": ("redirect", "no_spf_record")}
    count, complete, exceeded, unusable = await intel.spf_lookup_count(
        "v=spf1 redirect=gone.test", _spf_zone_txt({}, fail={"gone.test"}))
    assert unusable == {"gone.test": ("redirect", "lookup_failed")}


async def test_email_security_expands_spf_includes_for_the_lookup_limit(monkeypatch):
    """End-to-end: the report's count and verdict come from the expanded tree, so
    a real permerror is reported instead of a compliant-looking 2/10."""
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord(_SPF_OVERFLOW_ROOT)],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord("v=DMARC1; p=reject; rua=mailto:d@x.test")],
        ("default._domainkey.x.test", "TXT"): [_FakeTXTRecord("v=DKIM1; p=k")],
    }
    answers.update({(name, "TXT"): [_FakeTXTRecord(rec)]
                    for name, rec in _SPF_OVERFLOW_ZONE.items()})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    sp = out["spf_parsed"]
    assert sp["top_level_lookup_count"] == 2             # what the apex alone shows
    assert sp["lookup_count"] > intel.SPF_MAX_LOOKUPS    # what a receiver spends
    assert sp["exceeds_lookup_limit"] is True
    joined = " | ".join(out["issues"])
    assert "exceeds" in joined and "includes expanded" in joined
    assert out["grade"] == "FAIL"                        # permerror is a risk


async def test_email_security_does_not_claim_compliance_on_an_incomplete_count(monkeypatch):
    """When an include's lookup fails the count is a lower bound; the report must
    say so rather than presenting it as a clean n/10."""
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 include:gone.test -all")],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord("v=DMARC1; p=reject; rua=mailto:d@x.test")],
        ("default._domainkey.x.test", "TXT"): [_FakeTXTRecord("v=DKIM1; p=k")],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    assert out["spf_parsed"]["lookup_count_complete"] is False
    assert out["spf_parsed"]["exceeds_lookup_limit"] is False   # no false accusation
    assert any("incomplete" in i for i in out["issues"])
    assert out["grade"] != "PASS"


async def test_email_security_flags_pct_sp_and_missing_rua(monkeypatch):
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 -all")],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord("v=DMARC1; p=reject; sp=none; pct=20")],
        ("default._domainkey.x.test", "TXT"): [_FakeTXTRecord("v=DKIM1; p=k")],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    joined = " | ".join(out["issues"])
    assert "pct=20" in joined
    assert "sp=none" in joined
    assert "rua=" in joined


# --------------------------------------------------------------------------- #
# SMTP transport security (MTA-STS / TLS-RPT)
# --------------------------------------------------------------------------- #
def _email_zone(spf="v=spf1 -all", extra=None):
    answers = {
        ("x.test", "TXT"): [_FakeTXTRecord(spf)],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord("v=DMARC1; p=reject; rua=mailto:d@x.test")],
        ("default._domainkey.x.test", "TXT"): [_FakeTXTRecord("v=DKIM1; p=k")],
    }
    answers.update(extra or {})
    return answers


class _PolicyClient:
    """Serves (or refuses) the MTA-STS policy file."""
    def __init__(self, body=None, status=200):
        self.body, self.status, self.calls = body, status, []

    async def get(self, url, **kwargs):
        self.calls.append(url)
        if self.body is None:
            raise Exception("unreachable")
        return _FakeRespText(self.status, self.body)


async def test_email_security_reads_mta_sts_and_tls_rpt(monkeypatch):
    answers = _email_zone(extra={
        ("_mta-sts.x.test", "TXT"): [_FakeTXTRecord("v=STSv1; id=20260101")],
        ("_smtp._tls.x.test", "TXT"): [_FakeTXTRecord("v=TLSRPTv1; rua=mailto:t@x.test")],
    })
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    client = _PolicyClient("version: STSv1\nmode: enforce\nmx: mail.x.test\nmax_age: 604800\n")
    out = await intel.email_security("x.test", None, client)
    assert out["mta_sts"].startswith("v=STSv1")
    assert out["tls_rpt"].startswith("v=TLSRPTv1")
    assert out["mta_sts_mode"] == "enforce"
    assert out["mta_sts_policy"]["mx"] == ["mail.x.test"]
    assert client.calls == ["https://mta-sts.x.test/.well-known/mta-sts.txt"]
    assert out["grade"] == "PASS" and out["issues"] == []


async def test_email_security_absent_mta_sts_is_reported_not_raised_as_an_issue(monkeypatch):
    """Most domains publish no MTA-STS. Treating that as an issue would push
    nearly every domain to WARN and make the grade meaningless, so absence is a
    field, not a finding."""
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(_email_zone()))
    out = await intel.email_security("x.test", None, _PolicyClient())
    assert out["mta_sts"] is None and out["tls_rpt"] is None
    assert not any("MTA-STS" in i for i in out["issues"])
    assert out["grade"] == "PASS"


async def test_email_security_flags_published_but_broken_mta_sts(monkeypatch):
    """A record with no reachable policy file *is* a misconfiguration: senders
    fall back to strippable opportunistic TLS."""
    answers = _email_zone(extra={
        ("_mta-sts.x.test", "TXT"): [_FakeTXTRecord("v=STSv1; id=1")]})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None, _PolicyClient(body=None))
    assert out["mta_sts_policy"] is None
    assert any("policy file is unreachable" in i for i in out["issues"])
    assert out["grade"] == "WARN"


async def test_email_security_flags_a_served_but_invalid_mta_sts_policy(monkeypatch):
    """A 200 that isn't a policy file — a catch-all page, or an empty body — used
    to be recorded as a published policy with no issue raised, because the parser
    seeded a truthy dict. The record is not enforceable and must say so, and this
    is distinct from unreachable: the endpoint answers, so the content is what
    needs fixing."""
    for body in ("<html><body>Not found</body></html>", "", "garbage: value\n"):
        answers = _email_zone(extra={
            ("_mta-sts.x.test", "TXT"): [_FakeTXTRecord("v=STSv1; id=1")]})
        monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
        out = await intel.email_security("x.test", None, _PolicyClient(body))
        assert out["mta_sts_mode"] is None, body
        assert any("invalid (no usable mode=)" in i for i in out["issues"]), body
        assert not any("unreachable" in i for i in out["issues"]), body
        assert out["grade"] == "WARN", body


async def test_email_security_ignores_an_unrecognised_mta_sts_mode(monkeypatch):
    """A mode outside RFC 8461's three must not reach the report looking real."""
    answers = _email_zone(extra={
        ("_mta-sts.x.test", "TXT"): [_FakeTXTRecord("v=STSv1; id=1")]})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security(
        "x.test", None, _PolicyClient("version: STSv1\nmode: banana\n"))
    assert out["mta_sts_mode"] is None
    assert any("invalid (no usable mode=)" in i for i in out["issues"])


def test_mta_sts_report_wording_distinguishes_invalid_from_unreachable():
    unreachable = report._mta_sts_text({"mta_sts": "v=STSv1", "mta_sts_policy": None,
                                        "mta_sts_mode": None})
    assert "unreachable" in unreachable
    invalid = report._mta_sts_text({"mta_sts": "v=STSv1", "mta_sts_policy": {"mx": []},
                                    "mta_sts_mode": None})
    assert "invalid" in invalid and "not enforceable" in invalid
    assert "unreachable" not in invalid
    # And it must never read as though a policy is in effect.
    assert "unspecified" not in invalid


async def test_email_security_flags_non_enforcing_mta_sts_modes(monkeypatch):
    for mode, phrase in (("testing", "mode=testing"), ("none", "mode=none")):
        answers = _email_zone(extra={
            ("_mta-sts.x.test", "TXT"): [_FakeTXTRecord("v=STSv1; id=1")]})
        monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
        out = await intel.email_security(
            "x.test", None, _PolicyClient(f"version: STSv1\nmode: {mode}\n"))
        assert out["mta_sts_mode"] == mode
        assert any(phrase in i for i in out["issues"]), mode


async def test_email_security_without_a_client_skips_the_policy_fetch(monkeypatch):
    """The client is optional so callers that only want DNS keep working."""
    answers = _email_zone(extra={
        ("_mta-sts.x.test", "TXT"): [_FakeTXTRecord("v=STSv1; id=1")]})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    assert out["mta_sts"].startswith("v=STSv1")
    assert out["mta_sts_policy"] is None and out["mta_sts_mode"] is None
    assert not any("MTA-STS" in i for i in out["issues"])   # nothing was checked


def test_mta_sts_report_wording_covers_every_state():
    assert "not published" in report._mta_sts_text({})
    assert "unreachable" in report._mta_sts_text({"mta_sts": "v=STSv1"})
    enforce = report._mta_sts_text({"mta_sts": "v=STSv1", "mta_sts_policy": {"mode": "enforce"},
                                    "mta_sts_mode": "enforce"})
    assert "enforce" in enforce and "must use validated TLS" in enforce
    testing = report._mta_sts_text({"mta_sts": "v=STSv1", "mta_sts_policy": {"mode": "testing"},
                                    "mta_sts_mode": "testing"})
    assert "not enforcing" in testing


def test_md_emph_to_html_renders_shared_wording_safely():
    """Both writers share one MTA-STS string, so the converter must handle its
    markup and escape everything else."""
    assert report._md_emph_to_html("a **bold** and `code`") == \
        "a <strong>bold</strong> and <code>code</code>"
    assert report._md_emph_to_html("<script>x</script>") == \
        "&lt;script&gt;x&lt;/script&gt;"
    assert report._md_emph_to_html("**<b>**") == "<strong>&lt;b&gt;</strong>"


# --------------------------------------------------------------------------- #
# DNS zone transfer (AXFR)
# --------------------------------------------------------------------------- #
class _NSResolver:
    """Resolves nameserver hostnames to IPs; unknown names fail."""
    def __init__(self, mapping):
        self.mapping = mapping

    async def resolve(self, name, rtype, **kwargs):
        if rtype == "A" and name in self.mapping:
            return [self.mapping[name]]
        raise Exception(f"no {rtype} for {name}")


class _FakeZone:
    """Stands in for dns.zone.Zone — nodes are relative labels."""
    def __init__(self, origin):
        self.origin, self.nodes = origin, {}


def _patch_xfr(monkeypatch, nodes_by_ip=None, raises=None):
    """Patch dnspython's AXFR entry point. `nodes_by_ip` populates the zone for
    a server that allows the transfer; `raises` simulates refusal/timeout."""
    monkeypatch.setattr(intel, "_HAVE_XFR", True)
    monkeypatch.setattr(intel.dns.zone, "Zone", _FakeZone)
    monkeypatch.setattr(intel.dns.message, "make_query", lambda *a, **k: object())

    async def fake_xfr(where, zone, query, **kwargs):
        if raises and where in raises:
            raise raises[where]
        for label in (nodes_by_ip or {}).get(where, []):
            zone.nodes[_Label(label)] = object()
    monkeypatch.setattr(intel.dns.asyncquery, "inbound_xfr", fake_xfr)


class _Label:
    def __init__(self, text):
        self._t = text

    def to_text(self):
        return self._t

    def __hash__(self):
        return hash(self._t)

    def __eq__(self, other):
        return isinstance(other, _Label) and other._t == self._t


async def test_zone_transfer_reports_a_successful_axfr(monkeypatch):
    monkeypatch.setattr(intel, "get_resolver",
                        lambda ns: _NSResolver({"ns1.x.test": "10.0.0.1"}))
    _patch_xfr(monkeypatch, nodes_by_ip={"10.0.0.1": ["@", "www", "internal-vpn"]})
    out = await intel.zone_transfer("x.test", ["ns1.x.test"], None)
    assert out["transferred"] == {"ns1.x.test": 3}
    assert out["records"] == ["internal-vpn.x.test", "www.x.test", "x.test"]
    assert out["errors"] == {} and out["truncated"] is False


class TransferError(Exception):
    """Stands in for dns.query.TransferError — the server answered and declined."""


class Timeout(Exception):
    """Stands in for dns.exception.Timeout — no answer at all."""


async def test_zone_transfer_separates_refusal_from_unreachable(monkeypatch):
    """A server that answers and declines is correctly configured; one we never
    reached tells us nothing. Folding the second into the first would report a
    blocked network path as "transfers refused" — a false negative on a critical
    check, and exactly what a live run against Cloudflare-hosted NS produces."""
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _NSResolver(
        {"ns1.x.test": "10.0.0.1", "ns2.x.test": "10.0.0.2"}))
    _patch_xfr(monkeypatch, raises={"10.0.0.1": TransferError("REFUSED"),
                                    "10.0.0.2": Timeout("blocked")})
    out = await intel.zone_transfer("x.test", ["ns1.x.test", "ns2.x.test"], None)
    assert out["transferred"] == {}
    assert set(out["attempted"]) == {"ns1.x.test", "ns2.x.test"}
    assert out["refused"] == {"ns1.x.test": "TransferError"}
    assert out["errors"] == {"ns2.x.test": "Timeout"}


async def test_zone_transfer_unknown_failure_is_inconclusive_not_a_refusal(monkeypatch):
    """Default to "we don't know" for an unrecognised exception: claiming a
    refusal we can't prove is the dangerous direction."""
    monkeypatch.setattr(intel, "get_resolver",
                        lambda ns: _NSResolver({"ns1.x.test": "10.0.0.1"}))
    _patch_xfr(monkeypatch, raises={"10.0.0.1": Exception("something odd")})
    out = await intel.zone_transfer("x.test", ["ns1.x.test"], None)
    assert out["refused"] == {}
    assert out["errors"] == {"ns1.x.test": "Exception"}


async def test_zone_transfer_unresolvable_nameserver_is_an_error_not_a_pass(monkeypatch):
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _NSResolver({}))
    _patch_xfr(monkeypatch)
    out = await intel.zone_transfer("x.test", ["ghost.x.test"], None)
    assert out["attempted"] == []
    assert out["errors"] == {"ghost.x.test": "nameserver did not resolve"}


async def test_zone_transfer_caps_stored_records_but_keeps_the_exact_count(monkeypatch):
    monkeypatch.setattr(intel, "get_resolver",
                        lambda ns: _NSResolver({"ns1.x.test": "10.0.0.1"}))
    labels = [f"h{i:04d}" for i in range(intel.AXFR_RECORD_CAP + 25)]
    _patch_xfr(monkeypatch, nodes_by_ip={"10.0.0.1": labels})
    out = await intel.zone_transfer("x.test", ["ns1.x.test"], None)
    assert out["transferred"]["ns1.x.test"] == len(labels)      # exact count kept
    assert len(out["records"]) == intel.AXFR_RECORD_CAP         # storage capped
    assert out["truncated"] is True


async def test_zone_transfer_no_nameservers_or_no_dnspython_is_empty(monkeypatch):
    assert (await intel.zone_transfer("x.test", [], None))["attempted"] == []
    monkeypatch.setattr(intel, "_HAVE_XFR", False)
    out = await intel.zone_transfer("x.test", ["ns1.x.test"], None)
    assert out["transferred"] == {} and out["attempted"] == []


def test_successful_axfr_is_a_critical_entry_point():
    cf = {"detected": False, "candidates": {}}
    axfr = {"target.example": {"transferred": {"ns1.target.example": 42}, "attempted": ["ns1.target.example"],
                      "records": [], "errors": {}, "truncated": False}}
    eps = intel.summarize_entry_points([], cf, [], {}, [], [], axfr=axfr)
    assert [e["type"] for e in eps] == ["dns-zone-transfer"]
    assert eps[0]["severity"] == "critical"
    assert "42 record(s)" in eps[0]["summary"]
    # A refusal must not produce an entry point.
    refused = {"target.example": {"transferred": {}, "attempted": ["ns1.target.example"], "errors": {}}}
    assert intel.summarize_entry_points([], cf, [], {}, [], [], axfr=refused) == []


# --------------------------------------------------------------------------- #
# security.txt (RFC 9116)
# --------------------------------------------------------------------------- #
_SECURITY_TXT = """# our policy
Contact: mailto:security@target.example
Contact: https://target.example/report
Expires: 2030-01-01T00:00:00Z
Policy: https://internal-portal.target.example/vdp
Acknowledgments: https://target.example/thanks
Preferred-Languages: en
"""


class _PathClient:
    """Serves specific paths; everything else 404s. Records what was requested."""
    def __init__(self, by_path):
        self.by_path, self.calls = by_path, []

    async def get(self, url, **kwargs):
        from urllib.parse import urlparse
        self.calls.append(url)
        # Exact-path match: "/.well-known/security.txt" also *ends with*
        # "/security.txt", which would hide the fallback ordering.
        body = self.by_path.get(urlparse(url).path)
        return _FakeRespText(200, body) if body is not None else _FakeRespText(404, "")


async def test_security_txt_parsed_from_well_known_path():
    client = _PathClient({"/.well-known/security.txt": _SECURITY_TXT})
    out = await intel.security_txt(client, "target.example")
    assert out["host"] == "target.example"
    assert out["contact"] == ["mailto:security@target.example", "https://target.example/report"]
    # The Policy URL points at a host nothing else surfaced — the reason to parse it.
    assert out["policy"] == ["https://internal-portal.target.example/vdp"]
    assert out["expired"] is False
    assert client.calls == ["https://target.example/.well-known/security.txt"]


async def test_security_txt_falls_back_to_the_legacy_root_path():
    client = _PathClient({"/security.txt": _SECURITY_TXT})
    out = await intel.security_txt(client, "target.example")
    assert out["url"].endswith("/security.txt")
    assert len(client.calls) == 2                 # well-known tried first


async def test_security_txt_flags_an_expired_policy():
    body = _SECURITY_TXT.replace("2030-01-01", "2020-01-01")
    out = await intel.security_txt(_PathClient({"/.well-known/security.txt": body}), "target.example")
    assert out["expired"] is True


async def test_security_txt_unparseable_expires_is_neither_state():
    body = _SECURITY_TXT.replace("2030-01-01T00:00:00Z", "whenever")
    out = await intel.security_txt(_PathClient({"/.well-known/security.txt": body}), "target.example")
    assert out["expired"] is None                 # not False — we don't know


async def test_security_txt_ignores_a_catch_all_html_page():
    """A wildcard route returning the app's index page for every path must not
    be reported as a published security.txt."""
    html_page = "<html><body>Page not found</body></html>"
    assert await intel.security_txt(
        _PathClient({"/.well-known/security.txt": html_page}), "target.example") == {}
    # Nor a 200 that simply has no Contact field.
    assert await intel.security_txt(
        _PathClient({"/.well-known/security.txt": "Expires: 2030-01-01T00:00:00Z"}),
        "target.example") == {}


async def test_security_txt_absent_returns_empty():
    assert await intel.security_txt(_PathClient({}), "target.example") == {}


# --------------------------------------------------------------------------- #
# Email posture: include health, vendor fingerprinting, phishing read-out
# --------------------------------------------------------------------------- #
def test_uri_host_reduces_dmarc_uris_and_include_targets_to_a_hostname():
    assert intel._uri_host("mailto:abc@rep.redsift.cloud!10m") == "rep.redsift.cloud"
    assert intel._uri_host("https://uriports.com/dmarc/report") == "uriports.com"
    assert intel._uri_host("_spf.google.com") == "_spf.google.com"
    assert intel._uri_host("mailto:d@target.example") == "target.example"
    assert intel._uri_host("") == ""


def test_vendor_matching_is_anchored_to_a_domain_boundary():
    """A lookalike must not borrow a vendor's name — matching is on the URI's
    host and has to land on a real domain boundary."""
    assert intel._classify_vendor("mailto:x@notredsift.cloud.evil.example",
                                  intel.DMARC_REPORT_VENDORS) is None
    assert intel._classify_vendor("mailto:x@redsift.cloud.evil.example",
                                  intel.DMARC_REPORT_VENDORS) is None
    assert intel._classify_vendor("mailto:x@rep.redsift.cloud",
                                  intel.DMARC_REPORT_VENDORS) == "Red Sift OnDMARC"
    # An unrecognised vendor yields nothing rather than a wrong label.
    assert intel._classify_vendor("mailto:x@some-random-host.tld",
                                  intel.DMARC_REPORT_VENDORS) is None


def test_classify_dmarc_and_spf_vendors():
    dmarc = intel.parse_dmarc(
        "v=DMARC1; p=reject; rua=mailto:a@rep.redsift.cloud!10m,mailto:dmarc@target.example")
    assert intel.classify_dmarc_vendors(dmarc) == ["Red Sift OnDMARC"]
    spf = intel.parse_spf("v=spf1 include:spf.protection.outlook.com "
                          "include:u123.wl.sendgrid.net include:_spf.salesforce.com "
                          "include:internal.target.example -all")
    # Subdomains of a vendor's domain still match; unknown includes are ignored.
    assert intel.classify_spf_vendors(spf) == ["Microsoft 365", "SendGrid", "Salesforce"]
    assert intel.classify_spf_vendors(intel.parse_spf("v=spf1 -all")) == []


def test_classify_spf_vendors_covers_redirect():
    spf = intel.parse_spf("v=spf1 redirect=spf.protection.outlook.com")
    assert intel.classify_spf_vendors(spf) == ["Microsoft 365"]


async def test_classify_spf_includes_separates_dead_from_unpublished(monkeypatch):
    """The three states look identical in a plain TXT lookup but mean very
    different things — a non-existent target may be registrable, which is a
    spoofing vector, while one that merely publishes no SPF is only a permerror."""
    async def fake_status(target, ns):
        return {"gone.test": ("nxdomain", "com"),
                "empty.test": ("resolves", None),
                "slow.test": ("unknown", None)}[target]
    monkeypatch.setattr(intel, "cname_target_status", fake_status)
    out = await intel.classify_spf_includes(
        {"gone.test": ("include", "no_spf_record"),
         "empty.test": ("include", "no_spf_record"),
         "slow.test": ("include", "no_spf_record")}, None)
    by_target = {i["target"]: i for i in out}
    assert by_target["gone.test"]["state"] == "nxdomain"
    assert by_target["gone.test"]["closest_zone"] == "com"
    assert by_target["empty.test"]["state"] == "no_spf"
    # An inconclusive resolution must not be reported as either real state.
    assert by_target["slow.test"]["state"] == "lookup_failed"


async def test_classify_spf_includes_does_not_requery_a_failed_lookup(monkeypatch):
    """Targets whose TXT lookup already failed are inconclusive by definition —
    no point spending another query to learn the same thing."""
    calls = []

    async def fake_status(target, ns):
        calls.append(target)
        return "resolves", None
    monkeypatch.setattr(intel, "cname_target_status", fake_status)
    out = await intel.classify_spf_includes(
        {"broken.test": ("include", "lookup_failed")}, None)
    assert out == [{"target": "broken.test", "mechanism": "include",
                    "state": "lookup_failed", "closest_zone": None}]
    assert calls == []


async def test_email_security_flags_a_dead_spf_include_as_a_spoofing_vector(monkeypatch):
    # An empty TXT answer is a definitive "nothing published" (what a real
    # NXDOMAIN/NoAnswer produces via txt()), not a lookup failure.
    answers = _email_zone(spf="v=spf1 include:gone.test -all",
                          extra={("gone.test", "TXT"): []})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))

    async def fake_status(target, ns):
        return "nxdomain", "com"
    monkeypatch.setattr(intel, "cname_target_status", fake_status)
    out = await intel.email_security("x.test", None)
    health = out["spf_include_health"]
    assert health == [{"target": "gone.test", "mechanism": "include",
                       "state": "nxdomain", "closest_zone": "com"}]
    issue = next(i for i in out["issues"] if "gone.test" in i)
    assert "NXDOMAIN" in issue and "closest existing zone: com" in issue
    # The mechanism named is the one in the record.
    assert "include:gone.test" in issue
    # Hedged on registrability, exactly as the takeover wording is.
    assert "if that domain is registrable" in issue
    assert out["grade"] == "FAIL"          # a permerror is a real defect


async def test_email_security_names_a_dead_redirect_as_a_redirect(monkeypatch):
    """The finding has to name a mechanism the operator can find in their record.
    A domain with no include: at all must never be told to fix an include:."""
    answers = _email_zone(spf="v=spf1 redirect=gone.test",
                          extra={("gone.test", "TXT"): []})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))

    async def fake_status(target, ns):
        return "nxdomain", "com"
    monkeypatch.setattr(intel, "cname_target_status", fake_status)
    out = await intel.email_security("x.test", None)
    assert out["spf_include_health"] == [{"target": "gone.test", "mechanism": "redirect",
                                          "state": "nxdomain", "closest_zone": "com"}]
    issue = next(i for i in out["issues"] if "gone.test" in i)
    assert "redirect=gone.test" in issue
    assert "include:" not in issue
    # Same defect either way — the label changed, not the diagnosis.
    assert "NXDOMAIN" in issue and "if that domain is registrable" in issue
    assert out["grade"] == "FAIL"


async def test_email_security_flags_an_include_with_no_spf_record(monkeypatch):
    # An empty TXT answer is a definitive "nothing published" (what a real
    # NXDOMAIN/NoAnswer produces via txt()), not a lookup failure.
    answers = _email_zone(spf="v=spf1 include:empty.test -all",
                          extra={("empty.test", "TXT"): []})
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))

    async def fake_status(target, ns):
        return "resolves", None
    monkeypatch.setattr(intel, "cname_target_status", fake_status)
    out = await intel.email_security("x.test", None)
    assert out["spf_include_health"][0]["state"] == "no_spf"
    assert any("publishes no SPF record" in i for i in out["issues"])
    # No claim that anyone can hijack it — the name exists.
    assert not any("registrable" in i for i in out["issues"])


async def test_email_security_vendor_detection_does_not_change_the_grade(monkeypatch):
    """Using a managed DMARC service is good practice, not a finding. Letting it
    into `issues` would make the grade meaningless — same rule as MTA-STS."""
    answers = _email_zone(spf="v=spf1 include:spf.protection.outlook.com -all", extra={
        ("spf.protection.outlook.com", "TXT"): [_FakeTXTRecord("v=spf1 ip4:1.2.3.0/24 -all")],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord(
            "v=DMARC1; p=reject; rua=mailto:a@rep.redsift.cloud")],
    })
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    assert out["spf_vendors"] == ["Microsoft 365"]
    assert out["dmarc_vendors"] == ["Red Sift OnDMARC"]
    assert out["grade"] == "PASS" and out["issues"] == []


def test_phishing_posture_reads_out_each_enforcement_state():
    enforced = intel.phishing_posture(
        {"dmarc": "x", "dmarc_parsed": {"p": "reject", "pct": 100,
                                        "rua": ["mailto:a@rep.redsift.cloud"]},
         "spf_vendors": ["Microsoft 365"]}, [{"provider": "Proofpoint"}])
    assert enforced["enforced"] is True
    assert enforced["monitored_by"] == ["Red Sift OnDMARC"]
    assert enforced["gateway"] == "Proofpoint"
    assert "should fail" in enforced["summary"]
    assert "likely to be detected" in enforced["summary"]
    assert "Proofpoint" in enforced["summary"]
    # Describes likelihood, never promises an outcome.
    assert "will be blocked" not in enforced["summary"]

    monitoring = intel.phishing_posture(
        {"dmarc": "x", "dmarc_parsed": {"p": "none", "rua": []}}, [])
    assert monitoring["enforced"] is False
    assert "monitoring-only" in monitoring["summary"]
    assert "unlikely to be noticed" in monitoring["summary"]

    absent = intel.phishing_posture({"dmarc": None, "dmarc_parsed": {}}, [])
    assert "no DMARC published" in absent["summary"]

    partial = intel.phishing_posture(
        {"dmarc": "x", "dmarc_parsed": {"p": "quarantine", "pct": 20, "rua": []}}, [])
    assert partial["enforced"] is False       # partial coverage is not enforcement
    assert "20% of mail" in partial["summary"]


def test_phishing_posture_ignores_a_non_gateway_mx():
    """A mailbox host is not a filtering gateway and must not be reported as one."""
    p = intel.phishing_posture(
        {"dmarc": "x", "dmarc_parsed": {"p": "reject", "rua": []}},
        [{"provider": "Google Workspace"}])
    assert p["gateway"] is None
    assert "filtered by" not in p["summary"]


class NXDOMAIN(Exception):
    """Stands in for dns.resolver.NXDOMAIN — matched by class name, so the class
    must be named exactly this (a subclass under another name would not match).

    Pass `zone` to include an authority section, the way a real resolver returns
    the SOA of the closest enclosing zone alongside an NXDOMAIN.
    """
    def __init__(self, *args, zone=None):
        super().__init__(*args)
        self.zone = zone

    def responses(self):
        if not self.zone:
            return {}
        import dns.rdatatype
        return {"q": _NXResponse([_SOARRset(f"{self.zone}.", dns.rdatatype.SOA)])}


class NoAnswer(Exception):
    """Stands in for dns.resolver.NoAnswer — matched by class name."""


class _CnameTargetResolver:
    """Resolver for cname_target_status: names in `live` answer, names in
    `missing` raise NXDOMAIN, names in `noanswer` exist without an address, and
    anything else fails with a transport error (inconclusive)."""
    def __init__(self, live=(), missing=(), noanswer=()):
        self.live, self.missing, self.noanswer = set(live), set(missing), set(noanswer)

    async def resolve(self, name, rtype, **kwargs):
        if name in self.missing:
            raise NXDOMAIN(name)
        if name in self.noanswer:
            raise NoAnswer(name)
        if name in self.live:
            return ["1.2.3.4"] if rtype == "A" else ["::1"]
        raise Exception(f"timeout for {name} {rtype}")


class _SOARRset:
    def __init__(self, name, rdtype):
        self.name, self.rdtype = name, rdtype


class _NXResponse:
    def __init__(self, authority):
        self.authority = authority


async def test_cname_target_status_distinguishes_missing_live_and_inconclusive(monkeypatch):
    """NXDOMAIN on the target is the takeover signal; a resolvable target is not
    a finding; and a timeout must stay inconclusive rather than being reported."""
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _CnameTargetResolver(
        live=["ok.example.net"], missing=["gone.example.net"],
        noanswer=["exists.example.net"]))
    assert await sources.cname_target_status("gone.example.net", None) == ("nxdomain", None)
    assert await sources.cname_target_status("ok.example.net", None) == ("resolves", None)
    # The name exists, just carries no address — not a dangling target.
    assert await sources.cname_target_status("exists.example.net", None) == ("resolves", None)
    assert await sources.cname_target_status("slow.example.net", None) == ("unknown", None)
    assert await sources.cname_target_status("", None) == ("unknown", None)


async def test_cname_target_status_reports_the_closest_existing_zone(monkeypatch):
    """The SOA in an NXDOMAIN answer is what separates "the domain itself doesn't
    exist" from "a label is missing inside someone else's live zone"."""
    class _R:
        async def resolve(self, name, rtype, **kwargs):
            raise NXDOMAIN(name, zone="com" if "no-such-domain" in name
                           else "partner-company.example")
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _R())
    assert await sources.cname_target_status("a.no-such-domain.example", None) == \
        ("nxdomain", "com")
    assert await sources.cname_target_status("typo.partner-company.example", None) == \
        ("nxdomain", "partner-company.example")


async def test_cname_target_status_tolerates_nxdomain_without_authority(monkeypatch):
    """A resolver that surfaces no authority section must degrade to no zone, not
    raise — the status is still usable."""
    class _R:
        async def resolve(self, name, rtype, **kwargs):
            raise NXDOMAIN(name)          # plain, no .responses()
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _R())
    assert await sources.cname_target_status("gone.example.net", None) == ("nxdomain", None)


def test_mark_dangling_cname_flags_only_nxdomain():
    """"resolves" and "unknown" must never become client-facing findings."""
    for status in ("resolves", "unknown"):
        h = Host("dev.target.example", cname="gone.example.net")
        active.mark_dangling_cname(h, status)
        assert h.takeover is None and h.takeover_confidence is None
    h = Host("dev.target.example", cname="gone.example.net")
    active.mark_dangling_cname(h, "nxdomain")
    assert h.takeover is not None and "NXDOMAIN" in h.takeover


def test_mark_dangling_cname_confirms_only_a_claimable_provider():
    """NXDOMAIN proves the target is broken, not that an attacker could create
    it. Only a known takeover-prone provider — where re-registration is the
    service on offer — justifies "confirmed" and its critical severity."""
    h = Host("dev.target.example", cname="dev.target.example.s3.amazonaws.com")
    active.mark_dangling_cname(h, "nxdomain")
    assert h.takeover_confidence == "confirmed"
    assert "s3.amazonaws.com" in h.takeover and "claimable" in h.takeover


def test_takeover_table_covers_new_providers():
    # SELF_SERVE provider (re-registrable) -> confirmed; ACCOUNT_BOUND
    # (domain-verified) -> possible. Extends the table, reuses the logic.
    h = Host("dev.target.example", cname="myrepo.bitbucket.io")
    active.mark_dangling_cname(h, "nxdomain")
    assert h.takeover_confidence == "confirmed"          # bitbucket.io is SELF_SERVE
    h2 = Host("app.target.example", cname="app.netlify.app")
    active.mark_dangling_cname(h2, "nxdomain")
    assert h2.takeover_confidence == "possible"          # netlify.app is ACCOUNT_BOUND


def test_ns_takeover_becomes_a_zone_level_entry_point():
    from lrecon import intel
    h = Host("example.com", ns_takeover="Delegated nameserver ns1.dead.example does "
             "not exist (NXDOMAIN); ... controls this zone's DNS")
    eps = intel.summarize_entry_points([h], {"detected": False, "candidates": {}}, [], {}, [], [])
    ns = [e for e in eps if e["type"] == "ns-takeover"]
    assert len(ns) == 1 and ns[0]["severity"] == "high"
    assert ns[0]["attck"] == "T1584.002"


def test_mark_dangling_cname_does_not_claim_an_unknown_target_is_takeable():
    """Regression for the critical-severity false positive: a broken CNAME to a
    typo under a partner's domain is NXDOMAIN, but nobody outside that partner
    can register the name."""
    h = Host("dev.target.example", cname="typo.partner-company.example")
    assert not any(sig in h.cname for sig in intel.TAKEOVER_SIGS)
    active.mark_dangling_cname(h, "nxdomain", closest_zone="partner-company.example")
    assert h.takeover_confidence == "possible"
    # The evidence an operator needs to judge, and no assertion of claimability.
    assert "closest existing zone is partner-company.example" in h.takeover
    assert "claimability is unverified" in h.takeover


def test_mark_dangling_cname_still_reports_an_unsignatured_provider():
    """Downgrading confidence must not mean dropping the lead: a service nobody
    has written a signature for is still surfaced, just not as confirmed."""
    unknown = "abandoned.some-saas-nobody-signatured.io"
    assert not any(sig in unknown for sig in intel.TAKEOVER_SIGS)
    h = Host("dev.target.example", cname=unknown)
    active.mark_dangling_cname(h, "nxdomain", closest_zone="com")
    assert h.takeover_confidence == "possible"
    assert unknown in h.takeover


def test_unclaimable_nxdomain_is_high_not_critical():
    """The severity consequence of the downgrade, end to end."""
    cf = {"detected": False, "candidates": {}}
    h = Host("dev.target.example", cname="typo.partner-company.example")
    active.mark_dangling_cname(h, "nxdomain", closest_zone="partner-company.example")
    assert intel.summarize_entry_points([h], cf, [], {}, [], [])[0]["severity"] == "high"
    p = Host("dev.target.example", cname="dev.target.example.s3.amazonaws.com")
    active.mark_dangling_cname(p, "nxdomain")
    assert intel.summarize_entry_points([p], cf, [], {}, [], [])[0]["severity"] == "critical"


def test_mark_dangling_cname_does_not_overwrite_a_signature_finding():
    """A body-signature hit already carries corroborating evidence."""
    h = Host("dev.target.example", cname="dev.target.example.s3.amazonaws.com",
             takeover="Dangling CNAME -> ... unclaimed-service signature matched",
             takeover_confidence="likely")
    active.mark_dangling_cname(h, "nxdomain")
    assert h.takeover_confidence == "likely"


def test_check_takeover_sets_confidence_for_both_signature_paths():
    body_hit = Host("a.target.example", cname="a.target.example.s3.amazonaws.com")
    active._check_takeover(body_hit, "<html>nosuchbucket</html>", 404)
    assert body_hit.takeover_confidence == "likely"
    # Errored, but the provider's wording isn't one we know — still a lead.
    no_body = Host("b.target.example", cname="b.target.example.s3.amazonaws.com")
    active._check_takeover(no_body, "<html>something else</html>", 404)
    assert no_body.takeover_confidence == "possible"


def test_check_takeover_ignores_a_healthy_site_on_a_takeover_prone_provider():
    """The false positive that put a takeover row on every working CDN-hosted
    host: a CNAME into a signatured provider is not evidence of anything, and a
    2xx serving ordinary content is a site that is very much claimed."""
    for cname in ("zeroabstraction.github.io", "d.sni.global.fastly.net"):
        h = Host("www.target.example", cname=cname)
        active._check_takeover(h, "<html>welcome to my site</html>", 200)
        assert h.takeover is None and h.takeover_confidence is None


def test_check_takeover_without_a_status_does_not_invent_a_lead():
    """No status means the caller couldn't tell us how the fetch went; that is
    not the same as an error, and must not become a finding."""
    h = Host("www.target.example", cname="www.target.example.s3.amazonaws.com")
    active._check_takeover(h, "<html>a normal page</html>")
    assert h.takeover is None


def test_log_does_not_let_rich_eat_square_brackets(capsys):
    """rich parses `[...]` as markup and deletes what it recognises, which turned
    the cert hint into `pip install 'lrecon'` — an instruction that installs
    nothing — and stripped the `[i]` prefix off 17 other lines."""
    from lrecon.common import log
    log("[i] TLS cert inspection: cryptography not installed — skipping "
        "(pip install 'lrecon[tls]')")
    out = capsys.readouterr()
    text = (out.err + out.out).replace("\n", "")
    assert "[tls]" in text
    assert "[i]" in text


def test_log_still_colours_output():
    """Regression: highlighting was switched off alongside markup, which made the
    console monochrome. The two are independent — markup off keeps brackets
    literal, highlighting on is what makes a finding stand out."""
    import io, re
    from rich.console import Console
    from lrecon import common
    buf = io.StringIO()
    forced = Console(file=buf, force_terminal=True, width=200)
    with monkeypatched(common, "_console", forced), monkeypatched(common, "_HAVE_RICH", True):
        common.log("[i] 42 hosts 1.2.3.4 https://x.test (pip install 'lrecon[tls]')")
    written = buf.getvalue()
    assert "\x1b[" in written                        # ANSI escapes present
    # Colour codes sit *between* the bracket characters, so compare what a
    # reader actually sees rather than the raw byte string.
    visible = re.sub(r"\x1b\[[0-9;]*m", "", written)
    assert "[tls]" in visible and "[i]" in visible


def _render(line):
    """log() output through a forced-colour Console, as (raw, visible)."""
    import io
    from rich.console import Console
    from lrecon import common
    buf = io.StringIO()
    forced = Console(file=buf, force_terminal=True, width=300)
    with monkeypatched(common, "_console", forced), monkeypatched(common, "_HAVE_RICH", True):
        common.log(line)
    raw = buf.getvalue()
    return raw, re.sub(r"\x1b\[[0-9;]*m", "", raw).rstrip("\n")


def test_log_colours_the_prefix_by_severity():
    """A red [!] is findable while scrolling without reading the text."""
    styles = {}
    for prefix in ("[!]", "[+]", "[i]", "[-]", "[*]"):
        raw, visible = _render(f"{prefix} something happened")
        assert visible == f"{prefix} something happened"     # text untouched
        styles[prefix] = raw.split(prefix)[0]                # the opening escape
    # Warning, success and info must be visually distinct from each other.
    assert len({styles["[!]"], styles["[+]"], styles["[i]"]}) == 3
    assert all(s.startswith("\x1b[") for s in styles.values())


def test_severity_colour_does_not_disturb_the_message():
    """The two colouring layers have to compose: the prefix is styled by us, the
    body still goes through rich's highlighter, and neither alters the text."""
    line = "[+] 42 unique subdomains | 1.2.3.4 https://x.test (pip install 'lrecon[tls]')"
    raw, visible = _render(line)
    assert visible == line                       # byte-identical, brackets intact
    assert "1;32m[+]" in raw                     # our prefix style
    assert raw.count("\x1b[") > 4                # ...plus the highlighter's spans


def test_log_without_a_known_prefix_is_left_alone():
    line = "no prefix at all 1.2.3.4"
    raw, visible = _render(line)
    assert visible == line
    assert not raw.startswith("\x1b[2m")          # not accidentally dimmed


class monkeypatched:
    """Minimal attribute patcher — the colour test needs a real Console object,
    which pytest's monkeypatch fixture can't be used for at module import time."""
    def __init__(self, obj, name, value):
        self.obj, self.name, self.value = obj, name, value

    def __enter__(self):
        self.old = getattr(self.obj, self.name)
        setattr(self.obj, self.name, self.value)
        return self.value

    def __exit__(self, *exc):
        setattr(self.obj, self.name, self.old)


def test_provider_assigned_name_is_stale_dns_not_a_takeover():
    """An AWS load-balancer name carries an AWS-generated hash and ID. Deleting
    the balancer retires the name permanently — nobody can ask for it back, so
    calling it a takeover lead sends an operator chasing something unclaimable."""
    h = Host("app.target.example",
             cname="k8s-kubesyst-albingre-d961a91db8-1411441002.us-east-1.elb.amazonaws.com")
    active.mark_dangling_cname(h, "nxdomain", closest_zone="us-east-1.elb.amazonaws.com")
    assert h.takeover is None and h.takeover_confidence is None
    assert "cannot be re-created" in h.stale_dns and "not a takeover" in h.stale_dns
    # And specifically none of the hedged claimability language.
    assert "registrable" not in h.stale_dns and "claimable" not in h.stale_dns


def test_account_bound_provider_is_never_confirmed_from_dns_alone():
    """A Fastly hostname is not per-customer and can't be re-registered; the
    question is whether the *domain* can be attached elsewhere, which only the
    provider's verification answers."""
    h = Host("cdn.target.example", cname="d.sni.global.fastly.net")
    active.mark_dangling_cname(h, "nxdomain")
    assert h.takeover_confidence == "possible"
    assert "domain verification" in h.takeover


def test_self_serve_provider_stays_confirmed():
    """The downgrades must not soften the case that is genuinely claimable."""
    h = Host("dev.target.example", cname="dev.target.example.s3.amazonaws.com")
    active.mark_dangling_cname(h, "nxdomain")
    assert h.takeover_confidence == "confirmed"


def test_github_pages_account_only_matches_a_real_pages_host():
    assert active.github_pages_account("zeroabstraction.github.io") == "zeroabstraction"
    assert active.github_pages_account("ZeroAbstraction.GitHub.io.") == "zeroabstraction"
    # Pages does not serve deeper names, so there is no account to reason about.
    assert active.github_pages_account("a.b.github.io") is None
    assert active.github_pages_account("github.io") is None
    assert active.github_pages_account("example.com") is None
    assert active.github_pages_account(None) is None


class _FakeGitHubAPI:
    """Stands in for api.github.com/users/<name>."""
    def __init__(self, status):
        self.status, self.calls = status, []

    async def get(self, url, **kwargs):
        self.calls.append(url)
        if self.status is None:
            raise Exception("network down")
        return _FakeRespText(self.status, "")


async def test_github_pages_free_username_is_a_confirmed_takeover():
    h = Host("blog.target.example", cname="ghost-org.github.io",
             takeover="Dangling CNAME -> ghost-org.github.io (github.io); "
                      "unclaimed-service signature matched",
             takeover_confidence="likely")
    api = _FakeGitHubAPI(404)
    await active.resolve_github_pages_claimability(api, h)
    assert api.calls == ["https://api.github.com/users/ghost-org"]
    assert h.takeover_confidence == "confirmed"
    assert "does not exist" in h.takeover and "registering the username" in h.takeover


async def test_github_pages_taken_username_is_not_a_takeover():
    """GitHub serves the same 'Site not found' page whether the account is free
    or simply has no site, so the signature alone reads a working org's stale
    record as a takeover. The account lookup is what separates them."""
    h = Host("blog.target.example", cname="zeroabstraction.github.io",
             takeover="Dangling CNAME -> zeroabstraction.github.io (github.io); "
                      "unclaimed-service signature matched",
             takeover_confidence="likely")
    await active.resolve_github_pages_claimability(_FakeGitHubAPI(200), h)
    assert h.takeover is None and h.takeover_confidence is None
    assert "exists, so no one else can claim it" in h.stale_dns


async def test_github_pages_check_leaves_the_finding_alone_when_it_cannot_tell():
    """A rate limit or a network failure is not evidence in either direction —
    downgrading on one would hide real takeovers."""
    for api in (_FakeGitHubAPI(403), _FakeGitHubAPI(None)):
        h = Host("blog.target.example", cname="ghost-org.github.io",
                 takeover="signature matched", takeover_confidence="likely")
        await active.resolve_github_pages_claimability(api, h)
        assert h.takeover_confidence == "likely"
        assert h.stale_dns is None


async def test_github_pages_check_sends_the_token_when_there_is_one():
    seen = {}

    class _Api(_FakeGitHubAPI):
        async def get(self, url, **kwargs):
            seen.update(kwargs.get("headers") or {})
            return await super().get(url, **kwargs)

    h = Host("blog.target.example", cname="ghost-org.github.io",
             takeover="signature matched", takeover_confidence="likely")
    await active.resolve_github_pages_claimability(_Api(404), h, token="tok")
    assert seen.get("Authorization") == "Bearer tok"


def test_entry_point_takeover_severity_comes_from_confidence_not_text():
    """Regression for the old phrase-match on the summary string."""
    cf = {"detected": False, "candidates": {}}
    sev = {}
    for conf in ("confirmed", "likely", "possible"):
        h = Host("a.target.example", cname="c", takeover="wording that says nothing",
                 takeover_confidence=conf)
        eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
        sev[conf] = eps[0]["severity"]
        assert eps[0]["confidence"] == conf
    assert sev == {"confirmed": "critical", "likely": "critical", "possible": "high"}


class _AbsentRecordResolver:
    """Every name resolves to a definitive 'nothing published' answer."""
    async def resolve(self, name, rtype, **kwargs):
        raise NoAnswer(f"no {rtype} for {name}")


class _BrokenResolver:
    """Every lookup fails with a transport error (timeout/servfail), counting
    calls so the TCP retry can be observed."""
    def __init__(self):
        self.calls = []

    async def resolve(self, name, rtype, **kwargs):
        self.calls.append((name, rtype, kwargs.get("tcp", False)))
        raise Exception("LifetimeTimeout")


async def test_email_security_absent_records_fail_and_list_selectors(monkeypatch):
    """A definitive NoAnswer means the records really aren't published — that is
    a genuine FAIL, distinct from a lookup that errored out."""
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _AbsentRecordResolver())
    out = await intel.email_security("x.test", None)
    assert out["grade"] == "FAIL"
    assert out["spf"] is None and out["dmarc"] is None and out["dkim"] is False
    assert out["dkim_selector"] is None
    assert out["lookup_errors"] == []                     # nothing failed, records absent
    joined = " | ".join(out["issues"])
    assert "No SPF record" in joined and "No DMARC record" in joined
    # the selectors actually probed are recorded so "inconclusive" is explicit
    assert out["dkim_selectors_checked"] == list(intel.DKIM_SELECTORS)


async def test_email_security_failed_lookup_is_inconclusive_not_a_missing_record(monkeypatch):
    """A DNS timeout must NOT be reported as 'No SPF record' — that would put a
    false finding in a client deliverable. It is inconclusive instead."""
    broken = _BrokenResolver()
    monkeypatch.setattr(intel, "get_resolver", lambda ns: broken)
    out = await intel.email_security("x.test", None)
    joined = " | ".join(out["issues"])
    assert "SPF lookup failed (inconclusive" in joined
    assert "DMARC lookup failed (inconclusive" in joined
    assert "No SPF record" not in joined and "No DMARC record" not in joined
    assert out["lookup_errors"]                           # the failure is recorded
    assert out["grade"] != "FAIL"                         # not a confirmed failure
    # Apex TXT is retried over TCP — a large real-world TXT set exceeds UDP's
    # 512 bytes and SPF is exactly what goes missing on truncation.
    assert ("x.test", "TXT", True) in broken.calls


async def test_email_security_nxdomain_not_retried_over_tcp(monkeypatch):
    """NXDOMAIN/NoAnswer are real answers — retrying them over TCP is wasted
    queries against every DKIM selector."""
    class _Counting(_AbsentRecordResolver):
        def __init__(self):
            self.calls = []
        async def resolve(self, name, rtype, **kwargs):
            self.calls.append(kwargs.get("tcp", False))
            raise NXDOMAIN("nope")
    r = _Counting()
    monkeypatch.setattr(intel, "get_resolver", lambda ns: r)
    await intel.email_security("x.test", None)
    assert all(tcp is False for tcp in r.calls)


def test_classify_mail_provider_matches_known_hosts():
    assert intel._classify_mail_provider("ASPMX.L.GOOGLE.COM") == "Google Workspace"
    assert intel._classify_mail_provider("domain-com.mail.protection.outlook.com") == "Microsoft 365"
    assert intel._classify_mail_provider("mx1.example-corp.internal") is None


async def test_mail_infra_lookup_resolves_ip_and_classifies_provider(monkeypatch):
    answers = {("aspmx.l.google.com", "A"): ["142.250.152.26"]}
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))

    async def fake_get(url, timeout=None):
        assert "142.250.152.26" in url
        return _FakeResp(200, {"org": "AS15169 Google LLC", "country": "US"})
    client = type("C", (), {"get": staticmethod(fake_get)})()

    out = await intel.mail_infra_lookup(client, [{"host": "aspmx.l.google.com", "priority": 1}],
                                        "fake-token", None)
    assert out == [{"host": "aspmx.l.google.com", "priority": 1, "ips": ["142.250.152.26"],
                    "provider": "Google Workspace", "asn": "AS15169", "org": "Google LLC",
                    "country": "US"}]


async def test_mail_infra_lookup_dedupes_shared_mx_host(monkeypatch):
    answers = {("mx.example.com", "A"): ["1.2.3.4"]}
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _FakeDNSResolver({}))
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))

    async def fake_get(url, timeout=None):
        return _FakeResp(200, {})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    mx_records = [{"host": "mx.example.com", "priority": 10}, {"host": "mx.example.com", "priority": 20}]
    out = await intel.mail_infra_lookup(client, mx_records, None, None)
    assert len(out) == 1
    assert out[0]["priority"] == 10                  # first occurrence kept


async def test_mail_infra_lookup_keyless_still_enriches_asn_org(monkeypatch):
    # IPinfo's /json endpoint works without a token — ASN/org enrichment
    # must not be skipped outright just because no key is configured.
    answers = {("mx.unrecognized.test", "A"): ["9.9.9.9"]}
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))

    async def fake_get(url, timeout=None):
        assert "token=" not in url
        return _FakeResp(200, {"org": "AS64512 Example Net", "country": "US"})
    client = type("C", (), {"get": staticmethod(fake_get)})()

    out = await intel.mail_infra_lookup(client, [{"host": "mx.unrecognized.test", "priority": 5}],
                                        None, None)
    assert out == [{"host": "mx.unrecognized.test", "priority": 5, "ips": ["9.9.9.9"],
                    "provider": None, "asn": "AS64512", "org": "Example Net", "country": "US"}]


# --------------------------------------------------------------------------- #
# Live TLS certificate inspection
# --------------------------------------------------------------------------- #
from lrecon import tlsinfo

# Gate only the tests that need a real certificate, and gate them on the flag
# tlsinfo actually uses. cryptography is a required dependency now, so these
# should always run — the gate stays because `import cryptography` succeeding
# doesn't mean x509 loads: a half-installed native extension raises from
# `from cryptography import x509`, and that shouldn't take the whole file down
# with it (a module-level importorskip would silently skip every other test
# here too).
requires_crypto = pytest.mark.skipif(
    not tlsinfo.HAVE_CRYPTO, reason="cryptography present but x509 failed to import")

_CERT_KEY = None


def _cert_key():
    """One RSA key for every generated cert — keygen is slow, and built lazily so
    importing this module never requires cryptography."""
    global _CERT_KEY
    if _CERT_KEY is None:
        from cryptography.hazmat.primitives.asymmetric import rsa
        _CERT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _CERT_KEY


def _make_cert(cn="www.target.example", sans=("www.target.example", "api.target.example"), days=30,
               issuer_cn=None, not_before_days=1):
    """A DER certificate to parse — no network, no fixtures on disk."""
    import datetime
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization

    key = _cert_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]) if cn \
        else x509.Name([])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]) \
        if issuer_cn else subject
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
               .public_key(key.public_key()).serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=not_before_days))
               .not_valid_after(now + datetime.timedelta(days=days)))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False)
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


@requires_crypto
def test_parse_cert_extracts_names_issuer_and_validity():
    c = tlsinfo.parse_cert(_make_cert(cn="www.target.example",
                                      sans=("www.target.example", "api.target.example", "*.dev.target.example"),
                                      issuer_cn="Some CA"))
    assert c["cn"] == "www.target.example"
    assert c["sans"] == ["*.dev.target.example", "api.target.example", "www.target.example"]   # sorted, lowercased
    assert c["issuer"] == "some ca"
    assert c["expired"] is False and c["not_yet_valid"] is False
    assert c["self_signed"] is False
    assert 25 <= c["days_to_expiry"] <= 30


@requires_crypto
def test_parse_cert_flags_self_signed_and_expired():
    self_signed = tlsinfo.parse_cert(_make_cert(issuer_cn=None))
    assert self_signed["self_signed"] is True
    # not_valid_after in the past: negative `days` puts expiry before now.
    expired = tlsinfo.parse_cert(_make_cert(days=-5, not_before_days=30))
    assert expired["expired"] is True
    assert expired["days_to_expiry"] < 0


@requires_crypto
def test_parse_cert_tolerates_no_san_and_no_cn():
    no_san = tlsinfo.parse_cert(_make_cert(sans=()))
    assert no_san["sans"] == [] and no_san["cn"] == "www.target.example"
    no_cn = tlsinfo.parse_cert(_make_cert(cn=None, sans=("only.target.example",)))
    assert no_cn["cn"] is None and no_cn["sans"] == ["only.target.example"]


def test_parse_cert_malformed_returns_none_not_raises():
    assert tlsinfo.parse_cert(b"not a certificate") is None
    assert tlsinfo.parse_cert(b"") is None


def test_cert_names_folds_in_the_cn():
    """Older/internal CAs still put the only name in the CN."""
    assert tlsinfo.cert_names({"cn": "only.target.example", "sans": []}) == ["only.target.example"]
    both = tlsinfo.cert_names({"cn": "a.target.example", "sans": ["b.target.example"]})
    assert set(both) == {"a.target.example", "b.target.example"}
    assert tlsinfo.cert_names(None) == []


def test_cert_matches_scope_accepts_apex_subdomain_and_wildcard():
    assert tlsinfo.cert_matches_scope({"cn": None, "sans": ["target.example"]}, ["target.example"]) == "target.example"
    assert tlsinfo.cert_matches_scope({"cn": None, "sans": ["a.target.example"]}, ["target.example"]) == "a.target.example"
    assert tlsinfo.cert_matches_scope({"cn": None, "sans": ["*.target.example"]}, ["target.example"]) == "*.target.example"
    # A lookalike domain must not count as in scope.
    assert tlsinfo.cert_matches_scope({"cn": None, "sans": ["notx.example"]}, ["target.example"]) is None
    assert tlsinfo.cert_matches_scope({"cn": None, "sans": ["target.example.evil.net"]},
                                      ["target.example"]) is None


def test_in_scope_cert_names_drops_wildcards_and_other_tenants():
    """A shared/CDN cert carries other tenants' domains — those are not the
    client's assets. Wildcards aren't resolvable hosts, so they're dropped too."""
    cert = {"cn": "www.target.example",
            "sans": ["www.target.example", "api.target.example", "*.dev.target.example", "other-tenant.net"]}
    assert tlsinfo.in_scope_cert_names(cert, ["target.example"]) == ["api.target.example", "www.target.example"]


async def test_fetch_cert_returns_none_when_unreachable():
    """An unreachable or non-TLS peer must not raise into the scan."""
    assert await tlsinfo.fetch_cert("127.0.0.1", port=1, timeout=0.5) is None


@requires_crypto
async def test_fetch_cert_skips_cleanly_without_cryptography(monkeypatch):
    monkeypatch.setattr(tlsinfo, "HAVE_CRYPTO", False)
    assert await tlsinfo.fetch_cert("example.com") is None
    assert tlsinfo.parse_cert(_make_cert()) is None


def test_tls_sni_omitted_for_bare_ip():
    """SNI carries a hostname; sending an IP literal is invalid. Origin discovery
    depends on seeing the default cert an IP serves."""
    assert tlsinfo._is_ip("192.0.2.1") is True
    assert tlsinfo._is_ip("2001:db8::1") is True
    assert tlsinfo._is_ip("example.com") is False


async def test_cloudflare_origin_confirmed_by_cert_without_http_probe(monkeypatch):
    """A cert naming the target is stronger evidence than the Server header, and
    settles it without sending a request past the handshake."""
    monkeypatch.setattr(intel, "fetch_cert", _fake_fetch_cert(
        {"9.9.9.9": {"cn": "www.target.example", "sans": ["www.target.example"], "issuer": "Some CA"}}))
    probe = _RecordingProbeClient()
    hosts = {"a.target.example": Host("a.target.example", ips=["9.9.9.9"]),
             "cf.target.example": Host("cf.target.example", ips=["104.16.0.1"])}
    cf_nets = [ipaddress.ip_network("104.16.0.0/13")]
    monkeypatch.setattr(intel, "enrich_ipinfo", _no_ipinfo)
    # No apex SPF/MX candidates: keeps the test off the network, so the only
    # candidate is the unproxied in-scope host.
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _AbsentRecordResolver())
    out = await intel.cloudflare_origin_analysis(
        None, probe, ["target.example"], hosts, {}, cf_nets, active=True, resolver_ns=None)
    cand = out["candidates"]["9.9.9.9"]
    assert cand["confirmed"] is True
    assert "TLS cert" in cand["evidence"] and "www.target.example" in cand["evidence"]
    assert cand["cert"]["cn"] == "www.target.example"
    assert probe.calls == []                 # no HTTP request needed


async def test_cloudflare_origin_falls_back_to_host_header_when_cert_unhelpful(monkeypatch):
    """An out-of-scope or absent cert must not confirm, and must not stop the
    existing header probe from doing its job."""
    monkeypatch.setattr(intel, "fetch_cert", _fake_fetch_cert(
        {"9.9.9.9": {"cn": "shared-host.example", "sans": [], "issuer": "CA"}}))
    probe = _RecordingProbeClient(status=200, server="nginx")
    hosts = {"a.target.example": Host("a.target.example", ips=["9.9.9.9"]),
             "cf.target.example": Host("cf.target.example", ips=["104.16.0.1"])}
    monkeypatch.setattr(intel, "enrich_ipinfo", _no_ipinfo)
    # No apex SPF/MX candidates: keeps the test off the network, so the only
    # candidate is the unproxied in-scope host.
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _AbsentRecordResolver())
    out = await intel.cloudflare_origin_analysis(
        None, probe, ["target.example"], hosts, {}, [ipaddress.ip_network("104.16.0.0/13")],
        active=True, resolver_ns=None)
    cand = out["candidates"]["9.9.9.9"]
    assert cand["confirmed"] is True
    assert cand["evidence"].startswith("Host: target.example")
    assert probe.calls                        # the header probe still ran


def _fake_fetch_cert(by_ip):
    async def fake(host, port=443, sni=None, timeout=6.0):
        return by_ip.get(host)
    return fake


async def _no_ipinfo(client, ip, token):
    return {}


class _RecordingProbeClient:
    """Records every request so 'no HTTP touch' can be asserted."""
    def __init__(self, status=None, server=""):
        self.calls = []
        self._status, self._server = status, server

    class _Resp:
        def __init__(self, status_code, headers):
            self.status_code, self.headers = status_code, headers

    async def get(self, url, **kwargs):
        self.calls.append(url)
        if self._status is None:
            raise Exception("connection refused")
        return self._Resp(self._status, {"server": self._server})


# --------------------------------------------------------------------------- #
# Search-engine dorking (Google Custom Search API)
# --------------------------------------------------------------------------- #
def test_parse_cse_response_extracts_hits():
    data = {"items": [{"title": "Admin", "link": "https://target.example/admin", "snippet": "login"},
                      {"title": "No link"}]}   # missing link -> skipped
    out = dorking._parse_cse_response(data)
    assert out == [{"title": "Admin", "link": "https://target.example/admin", "snippet": "login"}]


def test_parse_cse_response_empty_on_missing_items():
    assert dorking._parse_cse_response({}) == []
    assert dorking._parse_cse_response({"error": {"code": 403}}) == []


async def test_google_dork_tags_category_severity_and_dedupes_by_link(monkeypatch):
    calls = []

    async def fake_get(url, params=None, timeout=None):
        calls.append(params)
        # every category "finds" the same URL -> should collapse to one hit
        return _FakeResp(200, {"items": [{"title": "Admin", "link": "https://target.example/admin",
                                          "snippet": "s"}]})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.google_dork(client, "target.example", "key", "cx", limiter)
    assert len(calls) == len(dorking.DORK_TEMPLATES)          # one query per template
    assert len(out) == 1                                       # deduped by link
    assert out[0]["category"] == dorking.DORK_TEMPLATES[0][0]  # first template wins
    assert out[0]["severity"] == dorking.DORK_TEMPLATES[0][2]
    assert terminal is False
    # scoped via siteSearch/siteSearchFilter (API-level), not a `site:` prefix folded
    # into the free-text query — several templates contain top-level OR, and a
    # `site:target.example` prefix only binds to the first OR branch, leaking later branches
    # to results outside the domain.
    assert all(c["siteSearch"] == "target.example" and c["siteSearchFilter"] == "i" for c in calls)
    assert all("site:" not in c["q"] for c in calls)


async def test_google_dork_stops_on_403_quota_or_bad_key(monkeypatch):
    async def fake_get(url, params=None, timeout=None):
        return _FakeResp(403)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.google_dork(client, "target.example", "bad-key", "cx", limiter)
    assert out == []
    assert terminal is True


async def test_google_dork_stops_on_400_bad_request():
    async def fake_get(url, params=None, timeout=None):
        return _FakeResp(400)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.google_dork(client, "target.example", "key", "bad-cx", limiter)
    assert out == []
    assert terminal is True


async def test_google_dork_network_exception_not_terminal():
    async def fake_get(url, params=None, timeout=None):
        raise Exception("boom")
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.google_dork(client, "target.example", "key", "cx", limiter)
    assert out == []
    assert terminal is False


def _fake_dork_domain(monkeypatch, behavior, calls):
    """Patch core.dork_domain with a per-(provider, domain) script.

    `behavior(provider, domain)` returns (hits, terminal); `calls` records
    (provider, domain) in order so failover and resume points are observable.
    """
    async def fake(client, domain, provider, keys, limiter):
        calls.append((provider, domain))
        return behavior(provider, domain)
    monkeypatch.setattr(core, "dork_domain", fake)


def _hit(domain, n=1):
    return [{"link": f"https://{domain}/{n}", "category": "admin-panel",
             "severity": "medium"}]


async def test_run_dorks_falls_back_to_next_backend_on_terminal_failure(monkeypatch):
    """A dead first backend must not sink the sweep. Google CSE is closed to new
    customers, so a stale CSE key beside a working Brave key is realistic — it
    used to yield zero hits."""
    calls = []
    _fake_dork_domain(monkeypatch, lambda p, d: (
        ([], True) if p == "google" else (_hit(d), False)), calls)
    hits, used = await core._run_dorks(None, ["a.com", "b.com"],
                                       ["google", "brave"], {}, None)
    assert used == ["brave"]
    assert sorted(h["link"] for h in hits) == ["https://a.com/1", "https://b.com/1"]
    assert ("brave", "a.com") in calls and ("brave", "b.com") in calls


async def test_run_dorks_resumes_at_the_failing_domain_not_from_the_start(monkeypatch):
    """Earlier domains were fully swept, but the failing one aborted partway
    through its categories — so the fallback re-sweeps that one and continues,
    without re-burning quota on the domains already done."""
    calls = []
    _fake_dork_domain(monkeypatch, lambda p, d: (
        ([], True) if (p == "google" and d == "b.com")
        else (_hit(d), False)), calls)
    hits, used = await core._run_dorks(None, ["a.com", "b.com", "c.com"],
                                       ["google", "brave"], {}, None)
    assert [d for p, d in calls if p == "google"] == ["a.com", "b.com"]
    assert [d for p, d in calls if p == "brave"] == ["b.com", "c.com"]
    assert used == ["google", "brave"]
    assert len(hits) == 3                       # a from google, b+c from brave


async def test_run_dorks_dedupes_hits_across_backends(monkeypatch):
    """_run_templates only dedupes within one domain; two engines routinely
    index the same URL, so the cross-backend dedupe has to live here."""
    calls = []
    shared = [{"link": "https://a.com/same", "category": "git-exposure",
               "severity": "high"}]

    def behavior(provider, domain):
        if provider == "google":
            return (shared, False) if domain == "a.com" else ([], True)
        return shared + _hit("b.com"), False

    _fake_dork_domain(monkeypatch, behavior, calls)
    hits, _ = await core._run_dorks(None, ["a.com", "b.com"],
                                    ["google", "brave"], {}, None)
    assert [h["link"] for h in hits] == ["https://a.com/same", "https://b.com/1"]


async def test_run_dorks_non_terminal_result_does_not_switch_backends(monkeypatch):
    """Only a terminal failure justifies failover — an empty-but-healthy sweep
    must not burn a second backend's quota."""
    calls = []
    _fake_dork_domain(monkeypatch, lambda p, d: ([], False), calls)
    hits, used = await core._run_dorks(None, ["a.com"], ["google", "brave"], {}, None)
    assert hits == [] and used == []
    assert [p for p, _ in calls] == ["google"]          # brave never touched


async def test_run_dorks_gives_up_after_every_backend_fails_terminally(monkeypatch):
    calls = []
    _fake_dork_domain(monkeypatch, lambda p, d: ([], True), calls)
    hits, used = await core._run_dorks(None, ["a.com"],
                                       ["google", "brave", "vertex"], {}, None)
    assert hits == [] and used == []
    assert [p for p, _ in calls] == ["google", "brave", "vertex"]


async def test_run_dorks_single_backend_behaves_like_the_old_loop(monkeypatch):
    """Regression: with one configured backend, a terminal failure still stops
    the remaining domains rather than retrying them."""
    calls = []
    _fake_dork_domain(monkeypatch, lambda p, d: ([], True), calls)
    hits, used = await core._run_dorks(None, ["a.com", "b.com"], ["brave"], {}, None)
    assert hits == [] and used == []
    assert calls == [("brave", "a.com")]               # b.com never queried


def test_configured_dork_providers_lists_every_ready_backend_in_order():
    vertex = {"access_token": "t", "project": "p", "engine": "e"}
    keys = {"google_cse": "k", "google_cse_cx": "cx", "brave": "b", "vertex": vertex}
    # ddg is keyless, so it is always present as the last (fallback) backend.
    assert dorking.configured_dork_providers(keys) == ["google", "brave", "vertex", "ddg"]
    assert dorking.configured_dork_providers({"brave": "b", "vertex": vertex}) \
        == ["brave", "vertex", "ddg"]
    # No search key at all still yields the keyless DuckDuckGo fallback.
    assert dorking.configured_dork_providers({}) == ["ddg"]


def test_configured_dork_providers_explicit_choice_never_falls_back():
    """Pinning a backend must not silently use a different one."""
    keys = {"google_cse": "k", "google_cse_cx": "cx", "brave": "b"}
    assert dorking.configured_dork_providers(keys, "brave") == ["brave"]
    assert dorking.configured_dork_providers(keys, "vertex") == []   # not configured


# --------------------------------------------------------------------------- #
# Dork backend selection + Brave / Vertex providers
# --------------------------------------------------------------------------- #
def test_select_dork_provider_auto_prefers_google_then_brave_then_vertex():
    vertex = {"access_token": "t", "project": "p", "engine": "e"}
    both = {"google_cse": "k", "google_cse_cx": "cx", "brave": "b", "vertex": vertex}
    assert dorking.select_dork_provider(both) == "google"
    assert dorking.select_dork_provider({"brave": "b", "vertex": vertex}) == "brave"
    assert dorking.select_dork_provider({"vertex": vertex}) == "vertex"
    # No keyed backend: the keyless ddg fallback is selected, never None.
    assert dorking.select_dork_provider({}) == "ddg"


def test_select_dork_provider_explicit_only_when_configured():
    keys = {"google_cse": "k", "google_cse_cx": "cx"}
    assert dorking.select_dork_provider(keys, "google") == "google"
    assert dorking.select_dork_provider(keys, "brave") is None      # not configured
    assert dorking.select_dork_provider(keys, "vertex") is None


def test_vertex_ready_needs_token_project_and_engine_or_datastore():
    assert dorking._vertex_ready({"access_token": "t", "project": "p", "engine": "e"}) is True
    assert dorking._vertex_ready({"access_token": "t", "project": "p", "datastore": "d"}) is True
    assert dorking._vertex_ready({"access_token": "t", "project": "p"}) is False   # no target
    assert dorking._vertex_ready({"project": "p", "engine": "e"}) is False         # no token
    assert dorking._vertex_ready(None) is False


def test_in_scope_matches_domain_and_subdomains_only():
    assert dorking._in_scope("https://target.example/a", "target.example") is True
    assert dorking._in_scope("https://sub.target.example/a", "target.example") is True
    assert dorking._in_scope("https://evilx.com/a", "target.example") is False   # not a suffix boundary
    assert dorking._in_scope("https://evil.example/a", "target.example") is False


def test_parse_brave_response_extracts_and_skips_linkless():
    data = {"web": {"results": [{"title": "Admin", "url": "https://target.example/admin", "description": "d"},
                                {"title": "no url"}]}}
    assert dorking._parse_brave_response(data) == [
        {"title": "Admin", "link": "https://target.example/admin", "snippet": "d"}]
    assert dorking._parse_brave_response({}) == []


def test_parse_vertex_response_pulls_link_title_snippet():
    data = {"results": [
        {"document": {"derivedStructData": {"link": "https://target.example/a", "title": "T",
                                            "snippets": [{"snippet": "s"}]}}},
        {"document": {"derivedStructData": {"title": "no link"}}}]}
    assert dorking._parse_vertex_response(data) == [
        {"title": "T", "link": "https://target.example/a", "snippet": "s"}]


async def test_brave_dork_tags_dedupes_scopes_and_sets_headers():
    calls = []

    async def fake_get(url, params=None, headers=None, timeout=None):
        calls.append({"url": url, "params": params, "headers": headers})
        return _FakeResp(200, {"web": {"results": [
            {"title": "Admin", "url": "https://target.example/admin", "description": "s"},
            {"title": "Off-scope", "url": "https://other.example/x", "description": "s"}]}})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.brave_dork(client, "target.example", "bkey", limiter)
    assert len(calls) == len(dorking.DORK_TEMPLATES)             # one query per template
    assert len(out) == 1                                          # deduped + off-scope dropped
    assert out[0]["link"] == "https://target.example/admin"
    assert out[0]["category"] == dorking.DORK_TEMPLATES[0][0]
    assert terminal is False
    assert all(c["headers"]["X-Subscription-Token"] == "bkey" for c in calls)
    assert all(c["params"]["q"].startswith("site:target.example ") for c in calls)


async def test_brave_dork_stops_on_401_and_429():
    for code in (401, 429):
        async def fake_get(url, params=None, headers=None, timeout=None):
            return _FakeResp(code)
        client = type("C", (), {"get": staticmethod(fake_get)})()
        limiter = enrich.RateLimiter(per_second=1000)
        out, terminal = await dorking.brave_dork(client, "target.example", "bad", limiter)
        assert out == []
        assert terminal is True


async def test_brave_dork_network_exception_not_terminal():
    async def fake_get(url, params=None, headers=None, timeout=None):
        raise Exception("boom")
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.brave_dork(client, "target.example", "b", limiter)
    assert out == []
    assert terminal is False


async def test_vertex_dork_posts_to_serving_config_with_bearer_and_scopes():
    calls = []

    async def fake_post(url, json=None, headers=None, timeout=None):
        calls.append({"url": url, "json": json, "headers": headers})
        return _FakeResp(200, {"results": [
            {"document": {"derivedStructData": {"link": "https://target.example/admin", "title": "T",
                                                "snippets": [{"snippet": "s"}]}}}]})
    client = type("C", (), {"post": staticmethod(fake_post)})()
    limiter = enrich.RateLimiter(per_second=1000)
    creds = {"access_token": "tok", "project": "proj", "location": "global", "engine": "eng"}
    out, terminal = await dorking.vertex_dork(client, "target.example", creds, limiter)
    assert len(out) == 1 and out[0]["link"] == "https://target.example/admin"
    assert terminal is False
    assert all(c["headers"]["Authorization"] == "Bearer tok" for c in calls)
    assert all("engines/eng/servingConfigs/default_search:search" in c["url"] for c in calls)
    assert all(c["json"]["query"].startswith("site:target.example ") for c in calls)


async def test_vertex_dork_terminal_when_config_incomplete():
    client = type("C", (), {"post": staticmethod(lambda *a, **k: None)})()
    limiter = enrich.RateLimiter(per_second=1000)
    # missing engine/datastore -> no serving-config URL -> terminal, no requests
    out, terminal = await dorking.vertex_dork(client, "target.example",
                                              {"access_token": "t", "project": "p"}, limiter)
    assert out == []
    assert terminal is True


async def test_vertex_dork_stops_on_403():
    async def fake_post(url, json=None, headers=None, timeout=None):
        return _FakeResp(403)
    client = type("C", (), {"post": staticmethod(fake_post)})()
    limiter = enrich.RateLimiter(per_second=1000)
    creds = {"access_token": "t", "project": "p", "datastore": "ds"}
    out, terminal = await dorking.vertex_dork(client, "target.example", creds, limiter)
    assert out == []
    assert terminal is True


def test_parse_ddg_response_unwraps_redirects_and_drops_ddg_links():
    html = (
        '<a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Ftarget.example%2Fadmin&rut=x">Admin</a>'
        '<a href="https://sub.target.example/login">Login</a>'
        '<a href="/l/?uddg=https%3A%2F%2Fother.example%2Fz">Off</a>'      # kept here, scoped later
        '<a href="https://duckduckgo.com/about">DDG nav</a>'              # dropped: ddg host
        '<a href="/settings">pref</a>'                                   # dropped: not a result URL
        '<a href="https://target.example/admin">dupe</a>')               # dedup vs first
    out = dorking._parse_ddg_response(html)
    links = [h["link"] for h in out]
    assert "https://target.example/admin" in links
    assert "https://sub.target.example/login" in links
    assert "https://other.example/z" in links                            # unwrapped, scope is a later step
    assert all("duckduckgo.com" not in l for l in links)
    assert links.count("https://target.example/admin") == 1              # deduped


async def test_ddg_dork_scopes_tags_and_posts_site_query():
    calls = []

    async def fake_post(url, data=None, headers=None, timeout=None, follow_redirects=None):
        calls.append({"url": url, "data": data})
        return _FakeRespText(200,
            '<a href="https://target.example/admin">a</a>'
            '<a href="https://other.example/x">b</a>')                    # off-scope, must drop
    client = type("C", (), {"post": staticmethod(fake_post)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out, terminal = await dorking.ddg_dork(client, "target.example", limiter)
    assert len(calls) == len(dorking.DORK_TEMPLATES)
    assert all(c["url"].startswith("https://lite.duckduckgo.com/") for c in calls)
    assert all(c["data"]["q"].startswith("site:target.example ") for c in calls)
    assert len(out) == 1 and out[0]["link"] == "https://target.example/admin"
    assert out[0]["category"] == dorking.DORK_TEMPLATES[0][0]
    assert terminal is False


# Trimmed from the page DuckDuckGo Lite actually served on 2026-12-25.
_DDG_CAPTCHA = """<html><head><title>DuckDuckGo</title></head><body>
<form id="challenge-form" action="//duckduckgo.com/anomaly.js?sv=lite&cc=sre" method="POST">
<div class="anomaly-modal__description">Unfortunately, bots use DuckDuckGo too.
Please complete the following challenge.</div></form></body></html>"""


async def _ddg_run(monkeypatch, status, body):
    lines, calls = [], []
    monkeypatch.setattr(dorking, "log", lines.append)

    async def fake_post(url, **kw):
        calls.append(url)
        return _FakeRespText(status, body)
    client = type("C", (), {"post": staticmethod(fake_post)})()
    out, terminal = await dorking.ddg_dork(client, "target.example", enrich.RateLimiter(1000))
    return out, terminal, "\n".join(lines), len(calls)


async def test_ddg_captcha_is_a_failure_whatever_status_it_arrives_with(monkeypatch):
    """A challenge page on a 200 used to parse as zero hits — a clean result."""
    for status in (200, 202):
        out, terminal, logged, n = await _ddg_run(monkeypatch, status, _DDG_CAPTCHA)
        assert out == [] and terminal is True and n == 1     # stops at the first one
        assert "blocked" in logged and "NOT fully searched" in logged


async def test_ddg_tells_no_results_apart_from_an_unrecognised_page(monkeypatch):
    _o, terminal, logged, _n = await _ddg_run(monkeypatch, 200, "<p>No results.</p>")
    assert terminal is False and logged == ""
    _o, terminal, logged, _n = await _ddg_run(monkeypatch, 200, "<p>redesigned page</p>")
    assert terminal is False and "unknown, not clean" in logged
    _o, terminal, logged, _n = await _ddg_run(monkeypatch, 500, "")
    assert terminal is False and "HTTP 500" in logged


def test_parse_ddg_response_handles_single_quotes_and_entities():
    html = ("<a rel='nofollow' href='https://target.example/a?x=1&amp;y=2'>x</a>"
            '<a href="//duckduckgo.com/l/?uddg=https%3A%2F%2Ftarget.example%2Fb%2520c&amp;rut=z">y</a>'
            '<a href="https://notduckduckgo.com/z">z</a>')
    assert [h["link"] for h in dorking._parse_ddg_response(html)] == [
        "https://target.example/a?x=1&y=2",
        "https://target.example/b%20c",                      # decoded once, not twice
        "https://notduckduckgo.com/z"]


async def test_ddg_dork_rate_limit_is_terminal():
    for code in (202, 429, 403):
        async def fake_post(url, data=None, headers=None, timeout=None, follow_redirects=None):
            return _FakeRespText(code, "")
        client = type("C", (), {"post": staticmethod(fake_post)})()
        limiter = enrich.RateLimiter(per_second=1000)
        out, terminal = await dorking.ddg_dork(client, "target.example", limiter)
        assert out == [] and terminal is True


async def test_dork_domain_dispatches_by_provider(monkeypatch):
    seen = {}

    async def fake_brave(client, domain, key, limiter):
        seen["brave"] = (domain, key)
        return [{"link": "https://target.example/a", "category": "c", "severity": "high"}], False
    monkeypatch.setattr(dorking, "brave_dork", fake_brave)
    keys = {"brave": "bk"}
    out, terminal = await dorking.dork_domain(None, "target.example", "brave", keys, None)
    assert seen["brave"] == ("target.example", "bk")
    assert out and terminal is False

    async def fake_ddg(client, domain, limiter):
        seen["ddg"] = domain
        return [{"link": "https://target.example/k", "category": "c", "severity": "low"}], False
    monkeypatch.setattr(dorking, "ddg_dork", fake_ddg)
    out, terminal = await dorking.dork_domain(None, "target.example", "ddg", {}, None)
    assert seen["ddg"] == "target.example"            # keyless: dispatched with no keys
    assert out and terminal is False


def test_resolve_vertex_merges_config_env_cli_with_precedence(monkeypatch):
    from lrecon import common
    monkeypatch.delenv("VERTEX_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("GOOGLE_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("VERTEX_PROJECT", raising=False)
    monkeypatch.delenv("GOOGLE_CLOUD_PROJECT", raising=False)
    monkeypatch.setenv("VERTEX_PROJECT", "env-proj")          # env overrides config
    args = argparse.Namespace(vertex_access_token="cli-tok",   # CLI overrides env/config
                              vertex_project=None, vertex_location=None,
                              vertex_engine=None, vertex_datastore=None)
    cfg = {"access_token": "cfg-tok", "project": "cfg-proj", "engine": "cfg-eng"}
    out = common._resolve_vertex(cfg, args)
    assert out["access_token"] == "cli-tok"
    assert out["project"] == "env-proj"
    assert out["engine"] == "cfg-eng"
    assert out["location"] == "global"                        # defaulted


def test_resolve_vertex_returns_none_when_nothing_configured(monkeypatch):
    from lrecon import common
    for v in ("VERTEX_ACCESS_TOKEN", "GOOGLE_ACCESS_TOKEN", "VERTEX_PROJECT",
              "GOOGLE_CLOUD_PROJECT", "VERTEX_LOCATION", "VERTEX_ENGINE", "VERTEX_DATASTORE"):
        monkeypatch.delenv(v, raising=False)
    args = argparse.Namespace(vertex_access_token=None, vertex_project=None,
                              vertex_location=None, vertex_engine=None, vertex_datastore=None)
    assert common._resolve_vertex(None, args) is None


# --------------------------------------------------------------------------- #
# VirusTotal domain intelligence (historical IP resolutions, WHOIS mirror)
# --------------------------------------------------------------------------- #
_VT_DOMAIN_RESPONSE = {
    "data": {
        "attributes": {
            "reputation": -5,
            "creation_date": 1000000000,             # 2001-09-09T01:46:40+00:00
            "last_modification_date": 1700000000,
            "whois": "Domain Name: X.COM\nRegistrar: Example Registrar",
            "whois_date": 1699000000,
            "categories": {"vendor1": "search engines"},
            "last_dns_records": [{"type": "A", "value": "1.2.3.4", "ttl": 300}],
            "last_analysis_stats": {"malicious": 2, "suspicious": 1, "harmless": 70},
        }
    }
}

_VT_RESOLUTIONS_RESPONSE = {
    "data": [
        {"attributes": {"ip_address": "1.2.3.4", "date": 1700000000}},
        {"attributes": {"ip_address": "5.6.7.8", "date": 1600000000}},
        {"attributes": {}},   # malformed entry, no ip_address -> skipped
    ]
}


def test_unix_to_iso_converts_and_handles_none():
    assert vt._unix_to_iso(1000000000) == "2001-09-09T01:46:40+00:00"
    assert vt._unix_to_iso(None) is None
    assert vt._unix_to_iso("not-a-number") is None


def test_parse_vt_domain_extracts_all_fields():
    out = vt._parse_vt_domain(_VT_DOMAIN_RESPONSE)
    assert out["reputation"] == -5
    assert out["creation_date"] == "2001-09-09T01:46:40+00:00"
    assert out["whois"].startswith("Domain Name: X.COM")
    assert out["malicious_votes"] == 2
    assert out["suspicious_votes"] == 1
    assert out["last_dns_records"] == [{"type": "A", "value": "1.2.3.4"}]


def test_parse_vt_domain_handles_missing_data_gracefully():
    out = vt._parse_vt_domain({})
    assert out["reputation"] is None
    assert out["malicious_votes"] == 0
    assert out["last_dns_records"] == []


def test_parse_vt_resolutions_sorted_newest_first_and_skips_malformed():
    out = vt._parse_vt_resolutions(_VT_RESOLUTIONS_RESPONSE)
    assert len(out) == 2                              # malformed entry dropped
    assert out[0]["ip"] == "1.2.3.4"                  # 2023-11-... newest
    assert out[1]["ip"] == "5.6.7.8"                  # 2020-09-... older


async def test_vt_domain_lookup_parses_200_response():
    async def fake_get(url, headers=None, timeout=None):
        assert headers["x-apikey"] == "vtkey"
        return _FakeResp(200, _VT_DOMAIN_RESPONSE)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await vt.vt_domain_lookup(client, "target.example", "vtkey")
    assert out["reputation"] == -5


async def test_vt_domain_lookup_returns_empty_on_401():
    async def fake_get(url, headers=None, timeout=None):
        return _FakeResp(401)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await vt.vt_domain_lookup(client, "target.example", "bad-key")
    assert out == {}


async def test_vt_ip_history_parses_resolutions():
    async def fake_get(url, headers=None, params=None, timeout=None):
        assert params["limit"] == 20
        return _FakeResp(200, _VT_RESOLUTIONS_RESPONSE)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    out = await vt.vt_ip_history(client, "target.example", "vtkey")
    assert len(out) == 2
    assert out[0]["ip"] == "1.2.3.4"


async def test_vt_domain_intel_combines_both_calls_and_waits_on_shared_limiter():
    wait_count = 0

    class _FakeLimiter:
        async def wait(self):
            nonlocal wait_count
            wait_count += 1

    call_urls = []

    async def fake_get(url, headers=None, params=None, timeout=None):
        call_urls.append(url)
        if url.endswith("/resolutions"):
            return _FakeResp(200, _VT_RESOLUTIONS_RESPONSE)
        return _FakeResp(200, _VT_DOMAIN_RESPONSE)
    client = type("C", (), {"get": staticmethod(fake_get)})()

    out = await vt.vt_domain_intel(client, "target.example", "vtkey", _FakeLimiter())
    assert wait_count == 2                            # one wait per call
    assert out["reputation"] == -5
    assert len(out["ip_history"]) == 2


async def test_vt_domain_intel_returns_empty_when_vt_has_nothing():
    async def fake_get(url, headers=None, params=None, timeout=None):
        return _FakeResp(404)
    client = type("C", (), {"get": staticmethod(fake_get)})()
    limiter = enrich.RateLimiter(per_second=1000)
    out = await vt.vt_domain_intel(client, "unseen-domain.test", "vtkey", limiter)
    assert out == {}


def test_summarize_entry_points_includes_dork_hits():
    dorks = [{"category": "git-exposure", "severity": "high", "title": "Index of /.git",
             "link": "https://target.example/.git/", "snippet": "Index of /.git"}]
    eps = intel.summarize_entry_points([], {"detected": False, "candidates": {}}, [], {}, [], [],
                                       dorks=dorks)
    assert len(eps) == 1
    assert eps[0]["type"] == "dork-hit"
    assert eps[0]["severity"] == "high"
    assert eps[0]["target"] == "https://target.example/.git/"
    assert eps[0]["attck"] == "T1593.002"


def test_summarize_entry_points_dorks_default_to_none_backward_compatible():
    # existing 6-positional-arg call sites (pre-dorking) must still work
    assert intel.summarize_entry_points([], {"detected": False, "candidates": {}}, [], {}, [], []) == []


def test_summarize_entry_points_ranks_critical_first():
    hosts = [
        Host("dev.target.example", cname="dev.target.example.s3.amazonaws.com",
             takeover="Dangling CNAME -> dev.target.example.s3.amazonaws.com (s3.amazonaws.com); "
                      "unclaimed-service signature matched",
             takeover_confidence="likely"),
        Host("legacy.target.example", vulns=["CVE-2026-1"]),
    ]
    cf = {"detected": True, "candidates": {"1.2.3.4": {"confirmed": True, "evidence": "e"}}}
    buckets = [{"name": "x-backup", "provider": "s3", "url": "https://x-backup.s3.amazonaws.com",
                "status": 200, "public": True}]
    eps = intel.summarize_entry_points(hosts, cf, buckets, {}, [], [])
    assert [e["type"] for e in eps][0] == "subdomain-takeover"
    assert eps[0]["severity"] == "critical"
    assert {"cloudflare-origin-bypass", "public-bucket", "known-cve"} <= {e["type"] for e in eps}


def test_summarize_entry_points_empty_when_nothing_found():
    hosts = [Host("a.target.example")]
    cf = {"detected": False, "candidates": {}}
    assert intel.summarize_entry_points(hosts, cf, [], {}, [], []) == []


def test_summarize_entry_points_flags_non_web_ports():
    h = Host("db.target.example", ports=[80, 443, 3389, 6379])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    nwp = [e for e in eps if e["type"] == "non-web-port"]
    assert len(nwp) == 1
    assert nwp[0]["target"] == "db.target.example"
    assert "3389 (RDP)" in nwp[0]["summary"]
    assert "6379 (Redis)" in nwp[0]["summary"]
    assert nwp[0]["summary"].endswith("3389 (RDP), 6379 (Redis)")  # only non-web ports listed
    assert nwp[0]["severity"] == "high"                        # worst of RDP/Redis (both high)
    assert nwp[0]["attck"] == "T1046"


def test_summarize_entry_points_no_non_web_port_finding_when_only_web_ports_open():
    h = Host("web.target.example", ports=[80, 443, 8443])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert not [e for e in eps if e["type"] == "non-web-port"]


def test_summarize_entry_points_unlisted_non_web_port_gets_generic_medium():
    h = Host("odd.target.example", ports=[80, 12345])   # not in NON_WEB_PORT_INFO
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    nwp = [e for e in eps if e["type"] == "non-web-port"][0]
    assert "12345" in nwp["summary"]
    assert nwp["severity"] == "medium"


def test_summarize_entry_points_includes_nvd_only_cves():
    # InternetDB gave CPEs but no vulns entries; --nvd found a critical CVE via CPE lookup.
    h = Host("legacy.target.example", nvd_cves=[{"id": "CVE-2026-9999", "cvss": 9.8}],
             tech_confirmed=True)      # critical requires a corroborated stack
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    assert eps[0]["type"] == "known-cve"
    assert eps[0]["severity"] == "critical"
    assert "CVE-2026-9999" in eps[0]["summary"]


def test_cve_entry_points_require_a_corroborated_tech_stack():
    """An entry point claims something is worth working now, and that rests on
    the vulnerable software actually being there. CVE lists come from banners
    that can be weeks stale."""
    cf = {"detected": False, "candidates": {}}
    confirmed = Host("a.target.example", vulns=["CVE-2026-1"],
                     nvd_cves=[{"id": "CVE-2026-1", "cvss": 9.8}], tech_confirmed=True)
    contradicted = Host("b.target.example", vulns=["CVE-2026-2"],
                        nvd_cves=[{"id": "CVE-2026-2", "cvss": 9.8}], tech_confirmed=False)
    unknown = Host("c.target.example", vulns=["CVE-2026-3"],
                   nvd_cves=[{"id": "CVE-2026-3", "cvss": 9.8}], tech_confirmed=None)
    eps = intel.summarize_entry_points([confirmed, contradicted, unknown], cf, [], {}, [], [])
    by_target = {e["target"]: e for e in eps}

    # Probe corroborates the reported CPE — full severity, as before.
    assert by_target["a.target.example"]["severity"] == "critical"
    assert "[tech-stack confirmed live]" in by_target["a.target.example"]["summary"]

    # Probe looked and found no matching software: not a priority lead at all.
    # It is still in the CVE hits section and the JSON — only the promotion goes.
    assert "b.target.example" not in by_target

    # Couldn't check: absence of evidence, so it stays but cannot top the list.
    assert by_target["c.target.example"]["severity"] == "high"
    assert "unverified" in by_target["c.target.example"]["summary"]


def test_unverified_cve_below_critical_does_not_get_promoted_upward():
    """The cap only ever lowers — a high-CVSS finding must not be inflated."""
    cf = {"detected": False, "candidates": {}}
    h = Host("c.target.example", vulns=["CVE-2026-3"], nvd_cves=[{"id": "CVE-2026-3", "cvss": 5.0}])
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert eps[0]["severity"] == "medium"


def test_summarize_entry_points_merges_vulns_and_nvd_by_max_cvss():
    h = Host("legacy.target.example", vulns=["CVE-2026-1"],
             nvd_cves=[{"id": "CVE-2026-1", "cvss": 5.0}, {"id": "CVE-2026-2", "cvss": 8.5}])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    assert eps[0]["severity"] == "high"               # driven by max CVSS 8.5, not the default medium
    assert "CVE-2026-1" in eps[0]["summary"] and "CVE-2026-2" in eps[0]["summary"]


def test_summarize_entry_points_excludes_dos_only_cves_and_surfaces_descriptions():
    h = Host("legacy.target.example", vulns=["CVE-2026-DOS", "CVE-2026-RCE"],
             nvd_cves=[
                 {"id": "CVE-2026-DOS", "cvss": 7.5, "dos_only": True, "desc": "Denial of service crash"},
                 {"id": "CVE-2026-RCE", "cvss": 6.1, "dos_only": False, "desc": "Auth bypass leads to RCE"},
             ])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    assert "CVE-2026-DOS" not in eps[0]["summary"]
    assert "CVE-2026-RCE" in eps[0]["summary"] and "Auth bypass leads to RCE" in eps[0]["summary"]
    assert "1 DoS-only CVE(s) excluded" in eps[0]["summary"]
    assert eps[0]["severity"] == "medium"              # driven by the surviving CVE's CVSS 6.1, not the DoS one's 7.5


def test_summarize_entry_points_skips_host_with_only_dos_cves():
    h = Host("dos-only.target.example", nvd_cves=[{"id": "CVE-2026-DOS", "cvss": 7.5, "dos_only": True}])
    cf = {"detected": False, "candidates": {}}
    assert intel.summarize_entry_points([h], cf, [], {}, [], []) == []


def test_summarize_entry_points_ranks_by_cvss_not_alphabetically():
    # Alphabetically CVE-2007-... sorts first; by severity it should sort last.
    h = Host("legacy.target.example", vulns=["CVE-2007-4723", "CVE-2024-9999"],
             tech_confirmed=True,
             nvd_cves=[
                 {"id": "CVE-2007-4723", "cvss": 2.1, "desc": "Minor info leak"},
                 {"id": "CVE-2024-9999", "cvss": 9.8, "desc": "Unauthenticated RCE"},
             ])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    summary = eps[0]["summary"]
    assert summary.index("CVE-2024-9999") < summary.index("CVE-2007-4723")
    assert eps[0]["severity"] == "critical"


def test_summarize_entry_points_truncates_large_cve_lists_with_a_count():
    vulns = [f"CVE-2026-{i}" for i in range(63)]              # unscored — no --nvd data
    h = Host("legacy.target.example", vulns=vulns)
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    summary = eps[0]["summary"]
    assert summary.startswith("63 known CVE(s)")
    assert "+58 more" in summary                              # 63 - 5 shown
    assert "run --nvd for full data" in summary                # all 63 unscored -> hint to enrich
    assert eps[0]["severity"] == "medium"                      # no CVSS data at all -> fallback


def test_cve_severity_below_medium_threshold_is_low_not_medium():
    assert intel._cve_severity(3.1) == "low"
    assert intel._cve_severity(0.0) == "low"
    assert intel._cve_severity(None) == "medium"      # missing CVSS still falls back to medium


def test_summarize_entry_points_low_cvss_nvd_cve_ranks_low():
    h = Host("legacy.target.example", nvd_cves=[{"id": "CVE-2026-1", "cvss": 3.1}])
    cf = {"detected": False, "candidates": {}}
    eps = intel.summarize_entry_points([h], cf, [], {}, [], [])
    assert len(eps) == 1
    assert eps[0]["severity"] == "low"


async def test_cloudflare_origin_detects_unproxied_leak(monkeypatch):
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _FakeDNSResolver({}))
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    hosts = {
        "target.example":     Host("target.example", ips=["104.16.5.5"]),        # CF edge
        "dev.target.example": Host("dev.target.example", ips=["45.79.10.20"]),   # leaked origin
    }

    async def fake_get(url, timeout=None):
        return _FakeResp(200, {})   # no org data in the response
    client = type("C", (), {"get": staticmethod(fake_get)})()
    res = await intel.cloudflare_origin_analysis(
        client, None, ["target.example"], hosts, {}, nets, active=False, resolver_ns=None)
    assert res["detected"] is True
    assert "target.example" in res["fronted"]
    assert "45.79.10.20" in res["candidates"]
    assert res["candidates"]["45.79.10.20"]["asn"] is None


async def test_cloudflare_origin_enriches_keylessly_without_ipinfo_token():
    # IPinfo's /json endpoint works without a token (lower, unauthenticated
    # rate limit) — ASN/org enrichment for CF-origin candidates must not be
    # skipped outright just because no --ipinfo-key/IPINFO_TOKEN is set.
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    hosts = {
        "target.example":     Host("target.example", ips=["104.16.5.5"]),
        "dev.target.example": Host("dev.target.example", ips=["45.79.10.20"]),
    }

    async def fake_get(url, timeout=None):
        assert "token=" not in url
        return _FakeResp(200, {"org": "AS63949 Linode, LLC"})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    res = await intel.cloudflare_origin_analysis(
        client, None, ["target.example"], hosts, {}, nets, active=False, resolver_ns=None)
    assert res["candidates"]["45.79.10.20"]["asn"] == "AS63949"


async def test_cloudflare_origin_enriches_candidates_with_asn_org(monkeypatch):
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    hosts = {
        "target.example":     Host("target.example", ips=["104.16.5.5"]),
        "dev.target.example": Host("dev.target.example", ips=["45.79.10.20"]),
    }

    async def fake_get(url, timeout=None):
        assert "45.79.10.20" in url
        return _FakeResp(200, {"org": "AS63949 Linode, LLC", "country": "US"})
    client = type("C", (), {"get": staticmethod(fake_get)})()
    res = await intel.cloudflare_origin_analysis(
        client, None, ["target.example"], hosts, {"ipinfo": "fake-token"}, nets,
        active=False, resolver_ns=None)
    cand = res["candidates"]["45.79.10.20"]
    assert cand["asn"] == "AS63949"
    assert cand["org"] == "Linode, LLC"


async def test_cloudflare_origin_skips_active_confirmation_without_domains():
    # An IP-only scope has no domain for the cert-scope match or the spoofed
    # `Host: domains[0]` header — the active-confirmation block must be skipped,
    # not crash on domains[0]. (The caller also skips CF-origin entirely for a
    # domainless scope; this guards the function itself.)
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    hosts = {
        "104.16.5.5":  Host("104.16.5.5", ips=["104.16.5.5"]),    # Cloudflare (fronted)
        "45.79.10.20": Host("45.79.10.20", ips=["45.79.10.20"]),  # non-CF candidate
    }

    async def fake_get(url, timeout=None):
        return _FakeResp(200, {"org": "AS63949 Linode, LLC"})
    client = type("C", (), {"get": staticmethod(fake_get)})()

    class _Boom:                                  # probe_client must not be touched
        async def get(self, *a, **k):
            raise AssertionError("active confirmation must not run without domains")

    res = await intel.cloudflare_origin_analysis(
        client, _Boom(), [], hosts, {}, nets, active=True, resolver_ns=None)
    assert res["detected"] is True
    assert res["candidates"]["45.79.10.20"]["confirmed"] is False


# --------------------------------------------------------------------------- #
# State: diffing
# --------------------------------------------------------------------------- #
def test_diff_snapshot_new_gone_and_ports():
    prev = {"ts": "2026-01-01", "hosts": {
        "a.target.example": {"ips": ["1.1.1.1"], "ports": [80]},
        "old.target.example": {"ips": ["2.2.2.2"], "ports": []},
    }}
    cur = [Host("a.target.example", ips=["1.1.1.1"], ports=[80, 443]),
           Host("new.target.example", ips=["3.3.3.3"], ports=[22])]
    d = state.diff_snapshot(prev, cur)
    assert d["new_hosts"] == ["new.target.example"]
    assert d["gone_hosts"] == ["old.target.example"]
    assert d["new_ports"] == {"a.target.example": [443]}


def test_state_key_folds_ip_targets_and_keeps_domain_only_stable():
    # A domain-only key is unchanged (existing snapshots stay continuous).
    assert state._state_key(["target.example"]) == "target.example"
    assert state._state_key(["target.example"], []) == "target.example"
    # IP targets fold in, so an IP-only run isn't keyed on the empty domain set
    # and two IP scopes get distinct keys instead of overwriting each other.
    ip_only = state._state_key([], ["1.1.1.1"])
    assert ip_only and ip_only != state._state_key([], ["2.2.2.2"])
    assert state._state_key([]) == ""            # no scope at all, still empty
    # Same domain, different CIDR expansions must not collide.
    a = state._state_key(["target.example"], ["10.0.0.1", "10.0.0.2"])
    b = state._state_key(["target.example"], ["10.0.1.1", "10.0.1.2"])
    assert a != b and a.startswith("target.example_ip-") and b.startswith("target.example_ip-")


# --------------------------------------------------------------------------- #
# ProjectDiscovery backend parsers (monkeypatched subprocess output)
# --------------------------------------------------------------------------- #
async def test_dnsx_parse(monkeypatch):
    monkeypatch.setattr(backends, "have", lambda t: True)
    async def fake_run(cmd, stdin=None, timeout=900):
        return '{"host":"www.target.example","a":["1.2.3.4"],"aaaa":[],"cname":["cdn.target.example."]}'
    monkeypatch.setattr(backends, "_run", fake_run)
    res = await backends.dnsx_resolve(["www.target.example"])
    assert res["www.target.example"]["a"] == ["1.2.3.4"]
    assert res["www.target.example"]["cname"] == "cdn.target.example"


async def test_httpx_parse(monkeypatch):
    monkeypatch.setattr(backends, "pd_httpx_bin", lambda: "httpx")
    async def fake_run(cmd, stdin=None, timeout=900):
        return ('{"input":"target.example","url":"https://target.example","status_code":200,'
                '"title":"Home","webserver":"nginx","tech":["React"],"favicon":"-9"}')
    monkeypatch.setattr(backends, "_run", fake_run)
    res = await backends.httpx_probe(["target.example"])
    assert res["target.example"]["status"] == 200
    assert res["target.example"]["tech"] == ["React"]
    assert res["target.example"]["favicon"] == "-9"


async def test_nuclei_parse(monkeypatch):
    monkeypatch.setattr(backends, "have", lambda t: True)
    async def fake_run_nuclei(cmd, stdin=None, timeout=1800):
        return ('{"host":"target.example","template-id":"t","matched-at":"https://target.example",'
                '"info":{"name":"Bug","severity":"high",'
                '"classification":{"cve-id":["CVE-2026-1"]}}}')
    monkeypatch.setattr(backends, "_run_nuclei", fake_run_nuclei)
    res = await backends.nuclei_scan(["https://target.example"])
    assert res[0]["severity"] == "high"
    assert res[0]["cve"] == ["CVE-2026-1"]


def test_looks_like_nuclei_finding_requires_both_fields():
    assert backends._looks_like_nuclei_finding(
        '{"template-id":"t","matched-at":"https://target.example"}') is True
    # a -stats status line: valid JSON, but not a finding
    assert backends._looks_like_nuclei_finding(
        '{"duration":"5s","hosts":3,"requests":120,"rps":24}') is False
    assert backends._looks_like_nuclei_finding("not json at all") is False
    assert backends._looks_like_nuclei_finding('{"template-id":"t"}') is False   # missing matched-at


class _FakeStreamReader:
    """Async-iterable fake for asyncio.StreamReader — yields pre-canned
    byte lines then raises StopAsyncIteration, matching `async for line in
    reader` usage."""
    def __init__(self, lines):
        self._lines = [l if isinstance(l, bytes) else l.encode() for l in lines]

    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self._lines:
            raise StopAsyncIteration
        return self._lines.pop(0)


class _FakeStreamWriter:
    def __init__(self):
        self.written = b""
        self.closed = False

    def write(self, data):
        self.written += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True


class _FakeNucleiProc:
    def __init__(self, stdout_lines, stderr_lines):
        self.stdin = _FakeStreamWriter()
        self.stdout = _FakeStreamReader(stdout_lines)
        self.stderr = _FakeStreamReader(stderr_lines)
        self.returncode = 0
        self.killed = False

    async def wait(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


async def test_run_nuclei_separates_findings_from_progress_and_streams_stderr(monkeypatch):
    stdout_lines = [
        '{"duration":"5s","hosts":3,"matched":0,"requests":120,"rps":24}\n',   # stats line
        '{"host":"target.example","template-id":"t1","matched-at":"https://target.example",'
        '"info":{"severity":"high"}}\n',
        "\n",                                                                  # blank -> skipped
    ]
    stderr_lines = ["[INF] some nuclei banner line\n"]
    fake_proc = _FakeNucleiProc(stdout_lines, stderr_lines)

    async def fake_create_subprocess_exec(*cmd, **kwargs):
        return fake_proc
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)

    logged = []
    monkeypatch.setattr(backends, "log", lambda msg: logged.append(msg))

    out = await backends._run_nuclei(["nuclei"], stdin=b"https://target.example\n", timeout=30)
    assert '"template-id":"t1"' in out
    assert "duration" not in out                       # stats line not returned as a finding
    assert fake_proc.stdin.written == b"https://target.example\n"
    assert fake_proc.stdin.closed is True
    assert any("duration" in m for m in logged)         # stats line logged live
    assert any("banner" in m for m in logged)           # stderr line logged live


async def test_run_nuclei_kills_process_on_timeout(monkeypatch):
    class _HangingStreamReader:
        def __aiter__(self):
            return self

        async def __anext__(self):
            await asyncio.sleep(10)   # never resolves within the test's timeout budget
            raise StopAsyncIteration

    class _HangingProc:
        def __init__(self):
            self.stdin = _FakeStreamWriter()
            self.stdout = _HangingStreamReader()
            self.stderr = _HangingStreamReader()
            self.returncode = None
            self.killed = False

        async def wait(self):
            return 0

        def kill(self):
            self.killed = True
            self.returncode = -9

    fake_proc = _HangingProc()

    async def fake_create_subprocess_exec(*cmd, **kwargs):
        return fake_proc
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    logged = []
    monkeypatch.setattr(backends, "log", lambda msg: logged.append(msg))

    out = await backends._run_nuclei(["nuclei"], stdin=b"x\n", timeout=0.05)
    assert out == ""
    assert fake_proc.killed is True
    assert any("timed out" in m for m in logged)


async def test_naabu_parse(monkeypatch):
    monkeypatch.setattr(backends, "have", lambda t: True)
    async def fake_run(cmd, stdin=None, timeout=300):
        return '{"ip":"1.2.3.4","port":443}\n{"ip":"1.2.3.4","port":80}'
    monkeypatch.setattr(backends, "_run", fake_run)
    res = await backends.naabu_scan("1.2.3.4")
    assert res == [80, 443]


def test_available_backends_shape():
    bk = backends.available_backends()
    assert set(bk) == {"subfinder", "dnsx", "httpx", "naabu", "nuclei", "psql (crt.sh)"}
    assert all(isinstance(v, bool) for v in bk.values())


# --------------------------------------------------------------------------- #
# Reporting: CSV target list
# --------------------------------------------------------------------------- #
def test_write_csv_one_row_per_subdomain_ip_pair():
    hosts = [
        Host("a.target.example", ips=["1.2.3.4"], asn="AS15169", org="Google LLC",
             country="US", scheme="https", http_status=200, source={"crtsh"},
             ip_asn={"1.2.3.4": "AS15169"}, ip_org={"1.2.3.4": "Google LLC"}),
        # multi-IP host: subdomain repeats, one row per IP, only one IP
        # resolved to an org — the other row's org stays blank rather
        # than falling back to a scalar that may belong to a different
        # IP on the same host.
        Host("multi.target.example", ips=["9.9.9.9", "8.8.8.8"], source={"seed"},
             ip_asn={"8.8.8.8": "AS15169"}, ip_org={"8.8.8.8": "Google LLC"}),
    ]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "targets.csv"
        n = report.write_csv(hosts, str(path))
        rows = list(csv.DictReader(path.open()))
    assert n == 3                                  # 1 + 2 IP rows
    assert list(rows[0].keys()) == ["subdomain", "ip", "org", "status"]
    assert rows[0] == {"subdomain": "a.target.example", "ip": "1.2.3.4", "org": "Google LLC",
                       "status": "live"}
    # resolves but no HTTP — still a valid target, flagged not dropped.
    assert rows[1] == {"subdomain": "multi.target.example", "ip": "9.9.9.9", "org": "",
                       "status": "resolves"}
    assert rows[2] == {"subdomain": "multi.target.example", "ip": "8.8.8.8", "org": "Google LLC",
                       "status": "resolves"}


def test_write_csv_single_ip_host_falls_back_to_scalar_org():
    # ip_org wasn't populated (e.g. a caller of apply_ipinfo() that omitted
    # the optional ip arg), but h.org is known and unambiguous for one IP.
    h = Host("a.target.example", ips=["1.2.3.4"], asn="AS15169", org="Google LLC")
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "targets.csv"
        report.write_csv([h], str(path))
        rows = list(csv.DictReader(path.open()))
    assert rows[0]["org"] == "Google LLC"


def test_every_resolve_full_caller_unpacks_three_values():
    """resolve_full() returns (ips, cname, nxdomain). This shipped a crash once
    already — the #46 signature change updated 3 of 5 callers, and the other two
    (`detect_wildcard`, the email MX path) raised ValueError on the first real
    run. A source-level check catches every caller at once, including any added
    later, which is the property that failed."""
    import re as _re
    root = Path(__file__).resolve().parent.parent / "lrecon"
    offenders = []
    for pyf in root.glob("*.py"):
        for i, line in enumerate(pyf.read_text().splitlines(), 1):
            if "await resolve_full(" not in line or line.lstrip().startswith("#"):
                continue
            # The assignment target, left of '='. Must unpack exactly three names.
            lhs = line.split("=")[0]
            if lhs.count(",") != 2:
                offenders.append(f"{pyf.name}:{i}: {line.strip()}")
    assert offenders == [], "resolve_full callers not unpacking 3 values:\n" + "\n".join(offenders)


def test_core_does_not_shadow_email_result_key():
    """core.run() builds `email` as the {domain: posture} dict returned as
    res["email"]. A website-scrape loop once did `for email in staff + roles`,
    rebinding it to an address string, so res["email"] became a str and
    write_markdown crashed on `.items()`. Guard the whole class: `email` must
    never be a loop variable in core.py."""
    core_src = (Path(__file__).resolve().parent.parent / "lrecon" / "core.py").read_text()
    offenders = [f"core.py:{i}: {ln.strip()}"
                 for i, ln in enumerate(core_src.splitlines(), 1)
                 if ln.lstrip().startswith("for email ")]
    assert offenders == [], "`email` result key shadowed by a loop var:\n" + "\n".join(offenders)


async def test_detect_wildcard_unpacks_resolve_full(monkeypatch):
    """Directly exercises the caller that crashed the user's run: it must unpack
    resolve_full's real 3-tuple, not raise ValueError."""
    class _R:
        async def resolve(self, name, rtype):
            if rtype == "A":
                return ["1.2.3.4"]
            raise Exception("no answer")
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _R())
    monkeypatch.setattr(sources, "_HAVE_DNS", True)
    out = await sources.detect_wildcard("target.example", None)
    assert out == {"1.2.3.4"}                         # ran to completion, no ValueError


async def test_resolve_full_flags_nxdomain_but_not_transient_failure(monkeypatch):
    """The scope-sheet drop hinges on this: an empty IP list from NXDOMAIN means
    dead, but an empty list from a timeout/SERVFAIL is inconclusive and must not
    read as dead."""
    import dns.resolver

    class _R:
        async def resolve(self, name, rtype):
            if name == "gone.test":
                raise dns.resolver.NXDOMAIN
            if name == "slow.test":
                raise dns.exception.Timeout          # not NXDOMAIN
            if name == "mail.test":
                raise dns.resolver.NoAnswer          # exists, no A/AAAA
            raise Exception("x")
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _R())
    monkeypatch.setattr(sources, "_HAVE_DNS", True)

    assert (await sources.resolve_full("gone.test", None))[2] is True    # confirmed dead
    assert (await sources.resolve_full("slow.test", None))[2] is False   # inconclusive
    assert (await sources.resolve_full("mail.test", None))[2] is False   # exists, MX-only


class _CN:
    def __init__(self, target):
        self.target = target


async def test_resolve_full_follows_cname_chain_to_terminal(monkeypatch):
    # app -> cdn -> dangling(no A). The single-hop version left cname at the live
    # middle hop; the chain walk must reach the dangling terminal so takeover
    # detection classifies the right name.
    import dns.resolver
    chain = {"app.target.example": "app.cdn.example", "app.cdn.example": "gone.herokuapp.com"}

    class _R:
        async def resolve(self, name, rtype):
            if rtype == "CNAME" and name in chain:
                return [_CN(chain[name] + ".")]
            raise dns.resolver.NoAnswer            # no A/AAAA anywhere, chain ends
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _R())
    monkeypatch.setattr(sources, "_HAVE_DNS", True)
    ips, cname, nx = await sources.resolve_full("app.target.example", None)
    assert ips == [] and cname == "gone.herokuapp.com"


async def test_detect_wildcard_unions_multiple_probes(monkeypatch):
    # A load-balanced wildcard hands out a different pool IP per query; the
    # multi-probe union must capture more than one.
    pool = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    calls = {"n": 0}

    class _R:
        async def resolve(self, name, rtype):
            if rtype == "A":
                ip = pool[calls["n"] % len(pool)]
                calls["n"] += 1
                return [ip]
            raise Exception("no answer")
    monkeypatch.setattr(sources, "get_resolver", lambda ns: _R())
    monkeypatch.setattr(sources, "_HAVE_DNS", True)
    out = await sources.detect_wildcard("target.example", None, probes=3)
    assert len(out) >= 2 and out.issubset(set(pool))


async def test_tcp_scan_covers_all_ips(monkeypatch):
    # Port 80 is open only on the SECOND IP; scanning ips[0] alone would miss it.
    async def fake_open(ip, port):
        if ip == "2.2.2.2" and port == 80:
            class _W:
                def close(self): pass
                async def wait_closed(self): pass
            return object(), _W()
        raise ConnectionRefusedError
    monkeypatch.setattr(active.asyncio, "open_connection", fake_open)
    h = Host(subdomain="target.example", ips=["1.1.1.1", "2.2.2.2"])
    await active.tcp_scan(h, [80], asyncio.Semaphore(4))
    assert 80 in h.ports


async def test_probe_web_ports_records_nonstandard_port():
    class _Resp:
        status_code = 200
        text = "<html><title>Admin Panel</title></html>"
    class _C:
        async def get(self, url, timeout=None, follow_redirects=None):
            assert url == "http://target.example:8080/"
            return _Resp()
    h = Host(subdomain="target.example", ips=["1.1.1.1"], ports=[80, 8080])
    await active.probe_web_ports(_C(), h)
    hit = [e for e in h.endpoints if e["path"] == ":8080/"]
    assert hit and hit[0]["status"] == 200 and hit[0]["title"] == "Admin Panel"


async def test_verify_emails_tries_each_mx_in_preference_order(monkeypatch):
    import lrecon.people as people
    attempted = []

    class _MX:
        def __init__(self, pref, ex):
            self.preference = pref
            self.exchange = ex
    class _R:
        async def resolve(self, name, rtype):
            return [_MX(20, "mx2.target.example."), _MX(10, "mx1.target.example.")]
    monkeypatch.setattr(people, "get_resolver", lambda ns: _R())
    monkeypatch.setattr(people, "_HAVE_DNS", True)

    async def fake_open(host, port, **kw):
        attempted.append(host)
        raise ConnectionRefusedError                # both MX unreachable
    monkeypatch.setattr(people.asyncio, "open_connection", fake_open)
    out = await people.verify_emails("target.example", ["a@target.example"], None)
    # Preference order (10 before 20), and BOTH tried, not just the first.
    assert attempted == ["mx1.target.example", "mx2.target.example"]
    assert out == {"a@target.example": "unknown"}


def test_save_snapshot_is_atomic_and_preserves_prior_on_failure(tmp_path, monkeypatch):
    from lrecon import state
    monkeypatch.setattr(state, "STATE_DIR", tmp_path)

    class _H:
        def __init__(self, s):
            self.subdomain = s
            self.ips = ["1.1.1.1"]
            self.ports = [443]
    state.save_snapshot(["target.example"], [_H("a.target.example")])
    good = state.load_prev_snapshot(["target.example"])
    assert "a.target.example" in good["hosts"]

    # A crash during the replace must not corrupt the existing snapshot.
    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(state.os, "replace", boom)
    try:
        state.save_snapshot(["target.example"], [_H("b.target.example")])
    except OSError:
        pass
    # Prior snapshot is intact and still parses; no truncated file leaked in.
    still = state.load_prev_snapshot(["target.example"])
    assert "a.target.example" in still["hosts"] and "b.target.example" not in still["hosts"]
    assert not list(tmp_path.glob("*.tmp"))


def test_user_agent_derived_from_package_version():
    from lrecon.common import USER_AGENT
    assert USER_AGENT.startswith("lrecon/") and "authorized-assessment" in USER_AGENT
    assert "2.2" not in USER_AGENT                    # no longer the stale hardcode


def test_write_csv_drops_only_confirmed_dead_and_wildcards():
    """The client approves this list before testing, so names that don't exist
    (NXDOMAIN) and DNS-wildcard noise are excluded — but a host that merely has
    no IP is NOT assumed dead: a timeout/SERVFAIL leaves no IP too, and dropping
    a possibly-live target off the authorised scope is the worse error."""
    hosts = [
        Host("live.target.example", ips=["1.2.3.4"], http_status=200),
        Host("gone.target.example", ips=[], nxdomain=True),           # confirmed non-existent
        Host("timeout.target.example", ips=[]),                       # inconclusive — no IP, NOT nxdomain
        Host("mailonly.target.example", ips=[]),                      # exists (MX-only), just no A record
        Host("wild.target.example", ips=["9.9.9.9"], wildcard=True),  # enum artefact
    ]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "targets.csv"
        n = report.write_csv(hosts, str(path))
        rows = list(csv.DictReader(path.open()))
    kept = [r["subdomain"] for r in rows]
    assert kept == ["live.target.example", "timeout.target.example", "mailonly.target.example"]   # gone + wild dropped
    assert n == 3
    # The inconclusive ones stay, honestly labelled rather than silently gone.
    assert {r["subdomain"]: r["status"] for r in rows}["timeout.target.example"] == "unresolved"


def test_write_csv_passive_only_keeps_the_full_discovered_list():
    """--passive-only never resolves, so no host is nxdomain and nothing is
    dropped for non-existence — the discovered-name list is the whole point."""
    hosts = [Host("a.target.example", ips=[]), Host("b.target.example", ips=[])]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "targets.csv"
        n = report.write_csv(hosts, str(path))
        rows = list(csv.DictReader(path.open()))
    assert n == 2
    assert all(r["status"] == "unresolved" and r["ip"] == "" for r in rows)
    # ...but a wildcard is still noise.
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "t.csv"
        report.write_csv([Host("w.target.example", wildcard=True)], str(path))
        assert list(csv.DictReader(path.open())) == []


# --------------------------------------------------------------------------- #
# Reporting: CF-origin-candidate IP list (nmap/nuclei handoff)
# --------------------------------------------------------------------------- #
def test_write_origin_ips_includes_confirmed_and_unconfirmed_sorted():
    cf = {"detected": True, "fronted": ["target.example"],
          "candidates": {
              "45.79.10.20": {"sources": ["unproxied:dev.target.example"], "confirmed": True},
              "9.9.9.9": {"sources": ["spf:target.example"], "confirmed": False},
          }}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.origin_ips.txt"
        n = report.write_origin_ips(cf, str(path))
        content = path.read_text()
    assert n == 2
    assert content == "45.79.10.20\n9.9.9.9\n"       # sorted, one per line


def test_write_origin_ips_empty_when_no_candidates():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.origin_ips.txt"
        n = report.write_origin_ips({"detected": False, "candidates": {}}, str(path))
        content = path.read_text()
    assert n == 0
    assert content == ""


def test_write_origin_ips_handles_missing_cf_key_gracefully():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.origin_ips.txt"
        n = report.write_origin_ips({}, str(path))
        assert n == 0
        n2 = report.write_origin_ips(None, str(path))
        assert n2 == 0


# --------------------------------------------------------------------------- #
# Reporting: HTML report — collapsible sections + escaping
# --------------------------------------------------------------------------- #
def test_write_html_minimal_data_does_not_crash_and_has_attack_surface():
    hosts = [Host("a.target.example", ips=["1.2.3.4"], http_status=200, scheme="https")]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], {}, str(path))
        content = path.read_text()
    assert content.startswith("<!doctype html>")
    assert 'id="attacksurface"' in content
    assert "a.target.example" in content
    # Removable filter chips: a per-table chip container plus the render helper
    # that builds them with an x-to-remove button.
    assert 'class="filterchips"' in content
    assert "function renderFilterChips(" in content
    assert "chip-x" in content
    # sections with no data must not render at all
    for absent in ("id=\"sources\"", "id=\"takeover\"", "id=\"cforigin\"", "id=\"people\""):
        assert absent not in content


def _country_hosts():
    return [
        Host("a.target.example", ips=["1.2.3.4"], ip_country={"1.2.3.4": "US"},
             server="nginx", http_status=200, scheme="https", vulns=["CVE-2021-1234"]),
        Host("multi.target.example", ips=["9.9.9.9", "8.8.8.8"],
             ip_country={"9.9.9.9": "US", "8.8.8.8": "IE"}, http_status=200, scheme="https"),
        Host("legacy.target.example", ips=["4.4.4.4"], country="FR", http_status=403, scheme="https"),
        Host("unknown.target.example", ips=["7.7.7.7"], http_status=403, scheme="https"),
    ]


def test_host_countries_reports_every_region_not_just_the_first():
    """Host.country is first-IP-wins, so a host balanced across regions looked
    like a single-country asset — the wrong answer for the scoping and
    data-residency questions this column gets read for."""
    a, multi, legacy, unknown = _country_hosts()
    assert report.host_countries(a) == "US"
    assert report.host_countries(multi) == "IE, US"
    # No per-IP data (enriched by a path that had none) — fall back, don't blank.
    assert report.host_countries(legacy) == "FR"
    assert report.host_countries(unknown) == "—"


def test_attack_surface_has_a_country_column_in_both_writers():
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown(_country_hosts(), ["target.example"], {}, str(md))
        report.write_html(_country_hosts(), ["target.example"], {}, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    assert "| Country |" in md_text and "<th>Country</th>" in html_text
    for text in (md_text, html_text):
        assert "IE, US" in text and "FR" in text


def test_certs_table_is_filterable():
    """Same complaint as the attack surface, same generic machinery — a real
    scope produces far too many cert rows to read top to bottom."""
    res = {"certs": [{"host": "a.target.example", "port": 443, "cn": "a.target.example",
                      "sans": ["a.target.example"], "issuer": "R3",
                      "not_after": "2027-01-01T00:00:00+00:00", "expired": False,
                      "self_signed": False, "days_to_expiry": 300}]}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html([Host("a.target.example")], ["target.example"], res, str(path))
        content = path.read_text()
    table = content.split('id="t-certs"')[1].split("</table>")[0]
    assert 'id="t-certs" data-filterable="1"' in content
    assert table.count("<th>") == table.count('class="filter-input"') == 6
    assert 'class="filtercount" data-for="t-certs"' in content


def test_attack_surface_table_is_filterable():
    """The filter row and its hook have to be present for the JS to bind to —
    the behaviour itself is exercised in a real browser, not here."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(_country_hosts(), ["target.example"], {}, str(path))
        content = path.read_text()
    assert 'id="t-attacksurface" data-filterable="1"' in content
    # One input per column of *this* table — a mismatch silently shifts every
    # filter onto the wrong column.
    table = content.split('id="t-attacksurface"')[1].split("</table>")[0]
    assert table.count("<th>") == table.count('class="filter-input"') == 9
    assert 'class="filtercount" data-for="t-attacksurface"' in content
    assert "resetFilters('t-attacksurface')" in content
    # The syntax is explained *above* the boxes it describes, not in a note
    # under the table where nobody looks before typing.
    assert content.index('class="filterhint"') < content.index('class="filter-input"')
    for example in ("443,8080", "!403", "!403,404", "!—"):
        assert example in content
    # The hint has to say substring, or nobody will guess `20` finds 2070.
    assert "2070" in content


def test_filter_js_matches_on_substring_including_numbers():
    """Behaviour is exercised in a browser; this guards the logic that makes it
    work, since a silent regression here is invisible in Python.

    Matching is plain substring in every column, numeric ones included: typing
    `20` has to surface 20, 2070 and 8020. Numbers were briefly matched as whole
    values to stop `443` pulling in `8443`, but filtering here is exploratory —
    you rarely know the exact port up front, which is why you are filtering."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(_country_hosts(), ["target.example"], {}, str(path))
        content = path.read_text()
    script = content.split("<script>")[1].split("</script>")[0]
    assert "split(',')" in script                       # comma-separated OR
    assert "term.parts.some(" in script                 # any part matches
    assert "cell.indexOf(part) !== -1" in script        # plain substring
    assert "^[0-9]+$" not in script                     # no whole-number special case
    # Negation still applies to the whole set, not just the first part.
    assert "term.negate ? !hit : hit" in script


def test_csv_export_js_skips_the_filter_row_and_hidden_rows():
    """Regression for two concrete defects: the filter row exporting as a row of
    empty strings, and a filtered export silently carrying rows the operator
    cannot see."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(_country_hosts(), ["target.example"], {}, str(path))
        content = path.read_text()
    assert "!row.classList.contains('filter-row')" in content
    assert "row.style.display !== 'none'" in content


def test_report_js_has_balanced_braces():
    """The whole page is one f-string, so an unescaped brace in the added CSS or
    JS silently corrupts the script block rather than raising."""
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(_country_hosts(), ["target.example"], {}, str(path))
        content = path.read_text()
    script = content.split("<script>")[1].split("</script>")[0]
    assert script.count("{") == script.count("}")
    # A doubled brace surviving into the output means an f-string escape leaked.
    assert "{{" not in script and "}}" not in script


def test_write_html_escapes_attacker_controlled_strings():
    hosts = [Host("<script>alert(1)</script>.target.example", ips=["1.2.3.4"],
                  server="<img src=x onerror=alert(2)>",
                  takeover='XSS" onmouseover="alert(3)')]
    res = {"entry_points": [{"severity": "critical", "target": hosts[0].subdomain,
                            "summary": "<script>evil()</script>", "attck": "T1"}]}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert "<script>alert(1)</script>" not in content
    assert "<img src=x onerror=alert(2)>" not in content
    assert 'onmouseover="alert(3)' not in content
    assert "<script>evil()</script>" not in content
    assert "&lt;script&gt;" in content


def test_write_html_renders_sections_only_when_data_present():
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = {
        "per_source": {"crtsh": 5},
        "breach": {"target.example": [{"name": "BigBreach", "date": "2022-01-01", "pwned": 100, "data": ["Emails"]}]},
        "buckets": [{"name": "x-backup", "provider": "s3", "url": "https://x", "status": 200, "public": True}],
    }
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert 'id="sources"' in content
    assert 'id="breach"' in content
    assert 'id="buckets"' in content
    assert "BigBreach" in content
    assert "x-backup" in content
    # sections with no data still absent
    assert 'id="nuclei"' not in content
    assert 'id="people"' not in content


def test_write_html_highlights_non_web_ports_in_attack_surface():
    hosts = [Host("db.target.example", ips=["1.2.3.4"], ports=[80, 443, 3389])]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], {}, str(path))
        content = path.read_text()
    assert '<span class="portflag"' in content
    assert ">3389</span>" in content
    assert "needs manual review" in content


def test_write_html_no_portflag_note_when_only_web_ports_open():
    hosts = [Host("web.target.example", ips=["1.2.3.4"], ports=[80, 443])]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], {}, str(path))
        content = path.read_text()
    assert '<span class="portflag"' not in content


def test_write_markdown_bolds_non_web_ports():
    hosts = [Host("db.target.example", ips=["1.2.3.4"], ports=[80, 443, 3389])]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown(hosts, ["target.example"], {}, str(path))
        content = path.read_text()
    assert "80, 443, **3389**" in content
    assert "need a manual look" in content


def test_write_html_cve_section_shows_tech_confirmed_badge():
    hosts = [Host("a.target.example", ips=["1.2.3.4"], vulns=["CVE-2026-1"], tech_confirmed=True),
             Host("b.target.example", ips=["5.6.7.8"], vulns=["CVE-2026-2"], tech_confirmed=False)]
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], {}, str(path))
        content = path.read_text()
    assert "TECH-CONFIRMED" in content
    assert "UNCONFIRMED" in content
    assert "CVE-2026-1" in content and "CVE-2026-2" in content


def test_write_html_vt_section_shows_intel_and_ip_history():
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = {"vt": {"target.example": {"reputation": -5, "malicious_votes": 2, "suspicious_votes": 1,
                            "creation_date": "2001-09-09T01:46:40+00:00",
                            "last_modification_date": "2023-11-14T22:13:20+00:00",
                            "ip_history": [{"ip": "1.2.3.4", "first_seen": "2023-11-14T22:13:20+00:00"},
                                          {"ip": "5.6.7.8", "first_seen": "2020-09-13T12:26:40+00:00"}]}}}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert 'id="vt"' in content
    assert "-5" in content
    assert "5.6.7.8" in content
    assert "hosting history" in content.lower()


def test_write_markdown_vt_section_renders_history_table():
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = {"vt": {"target.example": {"reputation": 0, "malicious_votes": 0, "suspicious_votes": 0,
                            "creation_date": None, "last_modification_date": None,
                            "ip_history": [{"ip": "9.9.9.9", "first_seen": "2024-01-01T00:00:00+00:00"}]}}}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert "VirusTotal" in content
    assert "9.9.9.9" in content
    assert "2024-01-01T00:00:00+00:00" in content


def _email_res(spf_parsed, spf="v=spf1 include:b.test -all"):
    return {"email": {"target.example": {"domain": "target.example", "grade": "WARN", "spf": spf,
                                "dmarc": None, "dkim": False, "dkim_selector": None,
                                "dkim_record": None, "spf_parsed": spf_parsed,
                                "dmarc_parsed": {}, "issues": []}}}


def test_spf_lookups_labels_the_count_it_actually_measured():
    """The budget spans include:/redirect= expansion, so a bare `n/10` would
    overclaim. Each state gets its own label, and an over-limit count — which
    stops early and is therefore a lower bound — is marked "at least"."""
    base = {"includes": ["b.test"], "redirect": None}
    # Clean, fully expanded count.
    assert report._spf_lookups(
        {**base, "lookup_count": 4, "lookup_count_complete": True,
         "exceeds_lookup_limit": False}) == ("4/10", "includes expanded", "")
    # Nothing delegates: no caveat needed at all.
    assert report._spf_lookups(
        {"includes": [], "redirect": None, "lookup_count": 2,
         "lookup_count_complete": True, "exceeds_lookup_limit": False}) == ("2/10", "", "")
    # Confirmed permerror, count cut short at the cap -> "≥", flagged bad.
    count, caveat, level = report._spf_lookups(
        {**base, "lookup_count": 12, "lookup_count_complete": False,
         "exceeds_lookup_limit": True})
    assert count == "≥12/10" and level == "bad" and "permerror" in caveat
    # A nested lookup failed: not an accusation, but not a compliance claim.
    count, caveat, level = report._spf_lookups(
        {**base, "lookup_count": 4, "lookup_count_complete": False,
         "exceeds_lookup_limit": False})
    assert count == "4/10" and level == "warn" and "incomplete" in caveat


def test_write_markdown_spf_lookup_count_carries_its_caveat():
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = _email_res({"includes": ["b.test"], "redirect": None, "all_qualifier": "-",
                      "lookup_count": 4, "lookup_count_complete": False,
                      "exceeds_lookup_limit": False})
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert "SPF DNS lookups:** 4/10" in content
    assert "incomplete" in content          # never a bare n/10 when unverified


def test_write_html_spf_lookup_count_flags_a_confirmed_permerror():
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = _email_res({"includes": ["b.test"], "redirect": None, "all_qualifier": "-",
                      "lookup_count": 12, "lookup_count_complete": False,
                      "exceeds_lookup_limit": True})
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert 'class="bad"' in content
    assert "&ge;12/10" in content or "≥12/10" in content
    assert "permerror" in content


def _posture_res():
    return {"email": {"target.example": {
        "domain": "target.example", "grade": "WARN",
        "spf": "v=spf1 include:spf.protection.outlook.com include:gone.test -all",
        "dmarc": "v=DMARC1; p=reject; rua=mailto:a@rep.redsift.cloud",
        "dkim": True, "dkim_selector": "selector1", "dkim_record": "v=DKIM1; p=k",
        "spf_parsed": {"includes": ["spf.protection.outlook.com", "gone.test"],
                       "redirect": None, "all_qualifier": "-", "lookup_count": 3,
                       "lookup_count_complete": True, "exceeds_lookup_limit": False},
        "dmarc_parsed": {"p": "reject", "rua": ["mailto:a@rep.redsift.cloud"]},
        "spf_include_health": [{"target": "gone.test", "mechanism": "include",
                                "state": "nxdomain", "closest_zone": "com"}],
        "spf_vendors": ["Microsoft 365"], "dmarc_vendors": ["Red Sift OnDMARC"],
        "phishing_posture": {"enforced": True, "policy": "reject", "pct": None,
                             "monitored_by": ["Red Sift OnDMARC"],
                             "gateway": "Proofpoint", "senders": ["Microsoft 365"],
                             "summary": "`p=reject` at full coverage — spoofing the exact "
                                        "domain should fail; aggregate reporting to Red Sift "
                                        "OnDMARC, so lookalike sending is likely to be "
                                        "detected."},
        "issues": ["SPF include:gone.test does not exist (NXDOMAIN)"]}}}


def test_write_markdown_email_shows_services_and_phishing_posture():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown([Host("target.example")], ["target.example"], _posture_res(), str(path))
        content = path.read_text()
    assert "Detected services:" in content
    assert "senders: Microsoft 365" in content
    assert "DMARC reporting: Red Sift OnDMARC" in content
    assert "inbound gateway: Proofpoint" in content
    assert "**Phishing posture:**" in content
    assert "likely to be detected" in content
    # The broken include is flagged where the includes are listed, not only in Issues.
    assert "`gone.test` (**does not exist**)" in content


def test_write_html_email_shows_services_and_phishing_posture():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html([Host("target.example")], ["target.example"], _posture_res(), str(path))
        content = path.read_text()
    assert "Detected senders:" in content and "Microsoft 365" in content
    assert "Detected DMARC reporting:" in content and "Red Sift OnDMARC" in content
    assert "Phishing posture:" in content
    # Shared posture wording renders its markup rather than leaking backticks.
    assert "<code>p=reject</code>" in content
    assert 'class="bad"' in content and "does not exist" in content


def _redirect_res():
    """A domain whose only SPF mechanism is a dead `redirect=` — no includes at
    all, so the flag has nowhere to appear except the redirect line."""
    res = _posture_res()
    e = res["email"]["target.example"]
    e["spf"] = "v=spf1 redirect=gone.test"
    e["spf_parsed"] = dict(e["spf_parsed"], includes=[], redirect="gone.test")
    e["spf_include_health"] = [{"target": "gone.test", "mechanism": "redirect",
                                "state": "nxdomain", "closest_zone": "com"}]
    e["issues"] = ["SPF redirect=gone.test does not exist (NXDOMAIN)"]
    return res


def test_writers_flag_a_broken_spf_redirect_on_the_redirect_line():
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("target.example")], ["target.example"], _redirect_res(), str(md))
        report.write_html([Host("target.example")], ["target.example"], _redirect_res(), str(html))
        md_text, html_text = md.read_text(), html.read_text()
    assert "**SPF redirect:** `gone.test` (**does not exist**)" in md_text
    assert "SPF redirect:" in html_text
    assert '<code>gone.test</code> <span class="bad">(does not exist)</span>' in html_text


def test_email_section_unchanged_when_no_analysis_present():
    """A pre-enrichment result dict must still render — no KeyError, and no empty
    'Detected services' or posture line."""
    res = {"email": {"target.example": {"domain": "target.example", "grade": "PASS", "spf": "v=spf1 -all",
                               "dmarc": None, "dkim": False, "dkim_selector": None,
                               "dkim_record": None, "spf_parsed": {}, "dmarc_parsed": {},
                               "issues": []}}}
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("target.example")], ["target.example"], res, str(md))
        report.write_html([Host("target.example")], ["target.example"], res, str(html))
        assert "Detected services" not in md.read_text()
        assert "Phishing posture" not in md.read_text()
        assert "Phishing posture" not in html.read_text()


def _takeover_hosts():
    return [
        Host("weak.target.example", ips=["1.2.3.4"], cname="w.s3.amazonaws.com",
             takeover="CNAME -> w.s3.amazonaws.com (s3.amazonaws.com); verify",
             takeover_confidence="possible"),
        Host("gone.target.example", cname="g.example.net",
             takeover="Dangling CNAME -> g.example.net; target name does not exist (NXDOMAIN)",
             takeover_confidence="confirmed"),
    ]


def test_write_markdown_takeover_shows_confidence_confirmed_first():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown(_takeover_hosts(), ["target.example"], {}, str(path))
        content = path.read_text()
    assert "confirmed — claimable at a known provider" in content
    assert "possible — unverified, see detail" in content
    # Highest confidence first: that's the order the leads get worked in.
    assert content.index("gone.target.example") < content.index("weak.target.example")


def test_write_html_takeover_has_confidence_column():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(_takeover_hosts(), ["target.example"], {}, str(path))
        content = path.read_text()
    assert "<th>Confidence</th>" in content
    assert 'class="bad"' in content and 'class="warn"' in content
    assert content.index("gone.target.example") < content.index("weak.target.example")


def test_takeover_report_tolerates_a_lead_with_no_confidence_set():
    """An unlabelled lead must still render, not vanish or raise."""
    hosts = [Host("old.target.example", cname="c", takeover="found some other way")]
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown(hosts, ["target.example"], {}, str(md))
        report.write_html(hosts, ["target.example"], {}, str(html))
        assert "old.target.example" in md.read_text()
        assert "old.target.example" in html.read_text()


def _stale_hosts():
    return [
        Host("app.target.example", cname="k8s-a-d961a91db8-1411441002.us-east-1.elb.amazonaws.com",
             stale_dns="CNAME -> k8s-a-d961a91db8-1411441002.us-east-1.elb.amazonaws.com "
                       "(elb.amazonaws.com); target no longer exists (NXDOMAIN). The name "
                       "is provider-assigned and cannot be re-created, so this is not a "
                       "takeover — remove the record"),
    ]


def test_stale_dns_renders_separately_from_takeover_leads():
    """A record nobody can claim is a hygiene finding. Mixing it into the
    takeover list is what made the AWS case read as an attack path."""
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown(_stale_hosts(), ["target.example"], {}, str(md))
        report.write_html(_stale_hosts(), ["target.example"], {}, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    assert "Stale DNS records — broken, not claimable" in md_text
    assert "app.target.example" in md_text and "cannot be re-created" in md_text
    assert "Subdomain takeover leads" not in md_text
    assert "Stale DNS records" in html_text and "app.target.example" in html_text
    assert "Subdomain takeover leads" not in html_text


def test_a_host_with_both_findings_is_reported_only_as_a_takeover():
    """Belt and braces: the takeover list is the more serious one, so a host that
    somehow carries both must not be listed twice or demoted."""
    h = Host("app.target.example", cname="c", takeover="real lead",
             takeover_confidence="confirmed", stale_dns="also stale")
    with tempfile.TemporaryDirectory() as d:
        md = Path(d) / "r.md"
        report.write_markdown([h], ["target.example"], {}, str(md))
        content = md.read_text()
    assert "real lead" in content
    assert "Stale DNS records" not in content


def _cert_res():
    return {"certs": [
        {"host": "www.target.example", "port": 443, "cn": "www.target.example",
         "sans": ["www.target.example", "api.target.example"], "issuer": "Real CA",
         "not_after": "2027-01-01T00:00:00+00:00", "not_before": "2026-01-01T00:00:00+00:00",
         "expired": False, "not_yet_valid": False, "days_to_expiry": 400,
         "self_signed": False},
        {"host": "mail.target.example", "port": 993, "cn": "mail.target.example", "sans": [],
         "issuer": "mail.target.example", "not_after": "2020-01-01T00:00:00+00:00",
         "not_before": "2019-01-01T00:00:00+00:00", "expired": True,
         "not_yet_valid": False, "days_to_expiry": -2000, "self_signed": True},
    ]}


def test_cert_flags_names_every_condition_worth_attention():
    good = {"expired": False, "not_yet_valid": False, "self_signed": False,
            "days_to_expiry": 400}
    assert report._cert_flags(good) == []
    soon = {**good, "days_to_expiry": 5}
    assert report._cert_flags(soon) == ["expires in 5d"]
    bad = {"expired": True, "not_yet_valid": False, "self_signed": True,
           "days_to_expiry": -10}
    flags = report._cert_flags(bad)
    assert "expired" in flags and "self-signed" in flags
    # An already-expired cert shouldn't also claim it "expires in -10d".
    assert not any("expires in" in f for f in flags)


def test_write_markdown_cert_section_lists_endpoints_flagged_first():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown([Host("www.target.example", ips=["1.2.3.4"])], ["target.example"],
                              _cert_res(), str(path))
        content = path.read_text()
    assert "TLS certificates (as served)" in content
    assert "`mail.target.example:993`" in content and "`www.target.example:443`" in content
    assert "expired" in content and "self-signed" in content
    # The flagged cert is the row that matters, so it sorts first.
    assert content.index("mail.target.example:993") < content.index("www.target.example:443")


def test_write_html_cert_section_flags_bad_certs():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html([Host("www.target.example", ips=["1.2.3.4"])], ["target.example"],
                          _cert_res(), str(path))
        content = path.read_text()
    assert "TLS certificates (as served)" in content
    assert "<th>SANs</th>" in content
    assert 'class="bad"' in content
    assert content.index("mail.target.example") < content.index("www.target.example:443")


def test_cert_section_absent_when_no_certs_read():
    """A run without the [tls] extra must not emit an empty section."""
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("a.target.example")], ["target.example"], {}, str(md))
        report.write_html([Host("a.target.example")], ["target.example"], {}, str(html))
        assert "TLS certificates" not in md.read_text()
        assert "TLS certificates" not in html.read_text()


def _axfr_res(allowed=True):
    if allowed:
        return {"axfr": {"target.example": {"transferred": {"ns1.target.example": 3},
                                   "attempted": ["ns1.target.example", "ns2.target.example"],
                                   "refused": {"ns2.target.example": "TransferError"},
                                   "records": ["target.example", "www.target.example", "internal-vpn.target.example"],
                                   "errors": {"ns3.target.example": "Timeout"},
                                   "truncated": False}}}
    return {"axfr": {"target.example": {"transferred": {}, "attempted": ["ns1.target.example"],
                               "refused": {"ns1.target.example": "TransferError"},
                               "records": [], "errors": {}, "truncated": False}}}


def test_write_markdown_axfr_section_shows_disclosure_and_inconclusive():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown([Host("a.target.example")], ["target.example"], _axfr_res(), str(path))
        content = path.read_text()
    assert "DNS zone transfer (AXFR)" in content
    assert "transfer ALLOWED" in content
    assert "internal-vpn.target.example" in content
    # An unreachable nameserver must read as inconclusive, never as a refusal.
    assert "not conclusive" in content and "Timeout" in content
    assert "unreachable, not a refusal" in content


def test_write_markdown_axfr_refusal_reads_as_correct_not_as_a_finding():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown([Host("a.target.example")], ["target.example"], _axfr_res(allowed=False), str(path))
        content = path.read_text()
    assert "refused by 1 nameserver(s) (correctly restricted)" in content
    assert "ALLOWED" not in content


def test_write_html_axfr_section_counts_only_allowed_transfers():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html([Host("a.target.example")], ["target.example"], _axfr_res(), str(path))
        content = path.read_text()
    assert "DNS zone transfer (AXFR)" in content
    assert "transfer ALLOWED" in content and "refused" in content
    assert "internal-vpn.target.example" in content


def test_axfr_section_absent_when_never_attempted():
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("a.target.example")], ["target.example"], {}, str(md))
        report.write_html([Host("a.target.example")], ["target.example"], {}, str(html))
        assert "zone transfer" not in md.read_text().lower()
        assert "zone transfer" not in html.read_text().lower()


def _stxt_res():
    return {"security_txt": [
        {"host": "target.example", "url": "https://target.example/.well-known/security.txt",
         "contact": ["mailto:security@target.example"], "expires": ["2020-01-01T00:00:00Z"],
         "policy": ["https://internal-portal.target.example/vdp"], "expired": True},
    ]}


def test_write_markdown_security_txt_flags_expired():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown([Host("target.example")], ["target.example"], _stxt_res(), str(path))
        content = path.read_text()
    assert "security.txt (RFC 9116)" in content
    assert "mailto:security@target.example" in content
    assert "expired" in content
    assert "internal-portal.target.example" in content


def test_write_html_security_txt_links_contact_and_policy():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html([Host("target.example")], ["target.example"], _stxt_res(), str(path))
        content = path.read_text()
    assert "security.txt (RFC 9116)" in content
    assert 'href="https://internal-portal.target.example/vdp"' in content
    assert "expired" in content
    # http/https/mailto are all valid, useful links.
    assert 'href="mailto:security@target.example"' in content


def test_write_html_security_txt_rejects_javascript_contact():
    # A hostile target controls its own security.txt; a javascript: contact must
    # never become an executable link in the analyst's report.
    res = {"security_txt": [
        {"host": "evil.example", "url": "https://evil.example/.well-known/security.txt",
         "contact": ["javascript:alert(document.cookie)"], "expires": [],
         "policy": [], "expired": False},
    ]}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html([Host("evil.example")], ["evil.example"], res, str(path))
        content = path.read_text()
    # The value may appear as escaped plain text, but never inside an href.
    assert 'href="javascript' not in content.lower()


def test_write_html_whois_section_shows_domain_even_when_rdap_lookup_failed():
    # core.py always populates one whois entry per domain, even on a total
    # RDAP lookup failure (unsupported TLD, network issue, domain not
    # found) — the section must still render that domain's row rather than
    # vanishing entirely just because every field came back empty.
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = {"whois": {"target.example": {"registrar": None, "created": None, "expires": None,
                               "last_changed": None, "nameservers": [], "status": [],
                               "registrant_name": None, "registrant_org": None,
                               "privacy_protected": None, "privacy_provider": None}}}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert 'id="whois"' in content
    assert "target.example" in content
    assert "Unknown" in content


def test_write_html_whois_shows_source_and_vt_mirror_cross_reference():
    hosts = [Host("a.io", ips=["1.2.3.4"])]
    res = {
        "whois": {"x.io": {**intel.empty_whois_entry(), "registrar": "WHOIS43 Registrar",
                           "source": "whois43"}},
        "vt": {"x.io": {"whois": "Domain Name: X.IO\nRegistrar: WHOIS43 Registrar\n"}},
    }
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["x.io"], res, str(path))
        content = path.read_text()
    assert "WHOIS (port 43)" in content


def test_whois_source_label_handles_all_combinations():
    assert report._whois_source_label(None) == "—"
    assert report._whois_source_label("rdap") == "RDAP"
    assert report._whois_source_label("whois43") == "WHOIS (port 43)"
    assert report._whois_source_label("vt-whois") == "VT WHOIS mirror"
    assert report._whois_source_label("rdap+whois43") == "RDAP + WHOIS (port 43)"
    assert report._whois_source_label("rdap+vt-whois") == "RDAP + VT WHOIS mirror"
    assert report._whois_source_label("rdap+whois43+vt-whois") == \
        "RDAP + WHOIS (port 43) + VT WHOIS mirror"


def test_write_html_whois_omits_vt_mirror_when_registrar_already_found():
    # VT's raw text is only surfaced as a cross-reference when the
    # structured lookup came up empty — not shown otherwise, to avoid
    # dumping an unparsed wall of text when it isn't needed.
    hosts = [Host("a.com", ips=["1.2.3.4"])]
    res = {
        "whois": {"target.example": {**intel.empty_whois_entry(), "registrar": "MarkMonitor Inc.",
                            "source": "rdap"}},
        "vt": {"target.example": {"whois": "Domain Name: X.COM\nRegistrar: MarkMonitor Inc.\n"}},
    }
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    assert "VirusTotal WHOIS mirror" not in content
    assert "RDAP</td>" in content


def test_write_markdown_whois_shows_source_and_vt_mirror_cross_reference():
    hosts = [Host("a.io", ips=["1.2.3.4"])]
    res = {
        "whois": {"x.io": {**intel.empty_whois_entry(), "source": None}},
        "vt": {"x.io": {"whois": "Domain Name: X.IO\nRegistrar: Some Registrar\n"}},
    }
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.md"
        report.write_markdown(hosts, ["x.io"], res, str(path))
        content = path.read_text()
    assert "VirusTotal WHOIS mirror" in content
    assert "Some Registrar" in content


def test_write_html_export_buttons_reference_a_table_id_that_exists():
    import re
    hosts = [Host("a.target.example", ips=["1.2.3.4"])]
    res = {"entry_points": [{"severity": "high", "target": "a.target.example", "summary": "x", "attck": "T1"}]}
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.html"
        report.write_html(hosts, ["target.example"], res, str(path))
        content = path.read_text()
    referenced_ids = set(re.findall(r"exportTableToCSV\('([^']+)'", content))
    table_ids = set(re.findall(r'<table id="([^"]+)"', content))
    assert referenced_ids and referenced_ids <= table_ids


# --------------------------------------------------------------------------- #
# OSINT user enumeration (people.py) — pure-logic parsers + pattern generation
# --------------------------------------------------------------------------- #
def test_parse_hunter_response_extracts_pattern_and_people():
    data = {"data": {"pattern": "{first}.{last}",
                     "emails": [
                         {"value": "Jane.Doe@target.example", "first_name": "Jane", "last_name": "Doe",
                          "position": "Engineer", "confidence": 91, "type": "personal"},
                         {"value": "info@target.example", "type": "generic"},
                     ]}}
    pattern, ppl = people._parse_hunter_response(data)
    assert pattern == "{first}.{last}"
    assert len(ppl) == 2
    named = next(p for p in ppl if p.email == "jane.doe@target.example")       # lowercased
    assert named.name == "Jane Doe"
    assert named.confidence == 91
    assert "hunter" in named.source
    role = next(p for p in ppl if p.email == "info@target.example")
    assert role.name is None


def test_parse_hunter_response_skips_entries_without_a_value():
    pattern, ppl = people._parse_hunter_response({"data": {"emails": [{"first_name": "No"}]}})
    assert ppl == []


def test_people_report_separates_individuals_from_shared_mailboxes():
    """'How many of our users are exposed' is a headcount question, and info@ is
    not headcount — so the two must be counted separately in the deliverable."""
    res = {"people": [Person(email="jane.doe@target.example", name="Jane Doe", source={"website"}),
                      Person(email="info@target.example", source={"website"}),
                      Person(email="bob@target.example", source={"hunter"})]}
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("target.example")], ["target.example"], res, str(md))
        report.write_html([Host("target.example")], ["target.example"], res, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    assert "People OSINT" in md_text
    assert "2 individual-looking address(es)" in md_text and "1 shared/role" in md_text
    assert "jane.doe@target.example" in md_text and "website" in md_text
    assert "<b>2</b> individual" in html_text and "<b>1</b> shared/role" in html_text
    # Individuals sort ahead of the shared mailboxes in both writers.
    assert md_text.index("bob@target.example") < md_text.index("info@target.example")


class _FaviconClient:
    """Serves one canned Shodan search response, recording the query it saw."""
    def __init__(self, payload, status=200):
        self.payload, self.status, self.calls = payload, status, []

    async def get(self, url, **kwargs):
        self.calls.append(kwargs.get("params", {}))
        return _FakeResp(self.status, self.payload)


async def test_favicon_pivot_returns_evidence_not_bare_ips():
    """The point of a favicon pivot is the evidence a match belongs to the
    target — org, hostnames, cert CN, title. The old version kept only the IP
    and dropped all of it."""
    payload = {"total": 2, "matches": [
        {"ip_str": "203.0.113.9", "port": 443, "hostnames": ["vpn.acme.example"],
         "org": "Acme Inc", "ssl": {"cert": {"subject": {"CN": "*.acme.example"}}},
         "http": {"title": "Acme VPN"}},
        {"ip_str": "198.51.100.7", "hostnames": [], "org": "Acme Inc"},
    ]}
    c = _FaviconClient(payload)
    out = await enrich.shodan_favicon_pivot(c, 12345, "key", [])
    ms = out["matches"]
    assert ms[0] == {"ip": "203.0.113.9", "port": 443, "hostnames": ["vpn.acme.example"],
                     "org": "Acme Inc", "cert_cn": "*.acme.example", "title": "Acme VPN",
                     "in_cf": False}
    assert ms[1]["hostnames"] == [] and ms[1]["cert_cn"] is None
    assert c.calls[0]["query"] == "http.favicon.hash:12345"


async def test_favicon_pivot_skips_a_too_common_hash_before_paging():
    """A framework-default favicon matches tens of thousands of unrelated hosts.
    Shodan reports the total up front, so the skip costs exactly one query."""
    c = _FaviconClient({"total": 8123, "matches": [{"ip_str": "1.2.3.4"}]})
    out = await enrich.shodan_favicon_pivot(c, 1, "key", [])
    assert out == {"skipped": 8123}
    assert len(c.calls) == 1                         # did not page results


async def test_favicon_pivot_flags_cloudflare_rather_than_dropping():
    """An origin answering on a shared favicon behind CF is worth seeing. The old
    version dropped CF hosts entirely — and, because in_cf was never imported
    into enrich, actually raised NameError on every call and returned nothing."""
    from lrecon.common import CF_FALLBACK
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]   # as the real caller passes them
    payload = {"total": 1, "matches": [{"ip_str": "104.16.0.1", "hostnames": ["x.acme.example"]}]}
    out = await enrich.shodan_favicon_pivot(_FaviconClient(payload), 1, "key", nets)
    assert out["matches"][0]["in_cf"] is True


async def test_favicon_pivot_uses_the_rate_limiter():
    class _L:
        def __init__(self): self.n = 0
        async def wait(self): self.n += 1
    lim = _L()
    await enrich.shodan_favicon_pivot(_FaviconClient({"total": 0, "matches": []}),
                                      1, "key", [], limiter=lim)
    assert lim.n == 1


async def test_favicon_pivot_no_key_is_a_noop():
    c = _FaviconClient({"total": 1, "matches": [{"ip_str": "1.2.3.4"}]})
    assert await enrich.shodan_favicon_pivot(c, 1, "", []) == {}
    assert c.calls == []                             # no key, no request


def test_favicon_scope_classification_and_expansion_candidates():
    """The ROE-relevant decision: which favicon matches become probe candidates.
    Only cross-domain hosts with a name — an in-scope name is already enumerated,
    a bare IP is nothing to probe by hostname."""
    from lrecon.sources import name_in_scope
    matches = [
        {"ip": "1.1.1.1", "hostnames": ["vpn.acme.example"]},          # in-scope
        {"ip": "2.2.2.2", "hostnames": ["shadow.acme-cdn.example"]},   # cross-domain
        {"ip": "3.3.3.3", "hostnames": []},                        # ip-only
        {"ip": "4.4.4.4", "hostnames": ["notacme.example"]},           # cross (boundary!)
    ]
    tagged, expand = enrich.classify_favicon_matches(matches, ["acme.example"], name_in_scope)
    by_ip = {m["ip"]: m["scope"] for m in tagged}
    assert by_ip == {"1.1.1.1": "in-scope", "2.2.2.2": "cross-domain",
                     "3.3.3.3": "ip-only", "4.4.4.4": "cross-domain"}
    # notacme.example is NOT treated as in-scope for acme.example — same label boundary
    # as every enum source (the P1 fix from #42).
    assert expand == {"shadow.acme-cdn.example": "2.2.2.2", "notacme.example": "4.4.4.4"}
    assert "vpn.acme.example" not in expand           # in-scope, not an expansion host


def test_favicon_report_renders_evidence_and_skip_lines():
    res = {"favicon_pivots": {
        111: {"matches": [
            {"ip": "203.0.113.9", "port": 443, "hostnames": ["shadow.other.example"],
             "org": "Acme Inc", "cert_cn": "*.other.example", "title": "Acme portal",
             "in_cf": False, "scope": "cross-domain"}]},
        222: {"skipped": 9001},
    }}
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("target.example")], ["target.example"], res, str(md))
        report.write_html([Host("target.example")], ["target.example"], res, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    for text in (md_text, html_text):
        assert "shadow.other.example" in text and "Acme Inc" in text     # evidence
        assert "cross-domain" in text
        assert "9,001" in text and "too common" in text              # skip line
    # The pivot table filters like the others.
    assert 'id="t-favicon" data-filterable="1"' in html_text


def test_seed_favicon_sources_ignores_enumerated_subdomains():
    """The pivot must seed only from the seed domains (+www), never from a
    subdomain running a vendor app — that subdomain serves the vendor's stock
    favicon (GitLab/cPanel/Google) and floods the pivot with unrelated hosts."""
    hosts = [
        Host("example.com", favicon_hash=111),          # the org's real favicon
        Host("www.example.com", favicon_hash=111),      # same canonical site
        Host("gitlab.example.com", favicon_hash=999),   # GitLab's stock icon
        Host("cpanel.example.com", favicon_hash=888),   # cPanel's stock icon
        Host("mail.example.com", favicon_hash=777),     # Google's
        Host("nofav.example.com", favicon_hash=None),
    ]
    out = enrich.seed_favicon_sources(hosts, ["example.com"])
    assert out == {111: ["example.com", "www.example.com"]}
    assert 999 not in out and 888 not in out and 777 not in out


async def test_favicon_data_uri_builds_an_inline_image(monkeypatch):
    class _Resp:
        def __init__(self, status, content, ctype):
            self.status_code, self.content = status, content
            self.headers = {"content-type": ctype} if ctype else {}

    class _C:
        def __init__(self, resp): self.resp = resp
        async def get(self, url, **kwargs): return self.resp

    # A PNG favicon keeps its mime type.
    uri = await enrich.favicon_data_uri(_C(_Resp(200, b"\x89PNGdata", "image/png")), "https://target.example")
    assert uri.startswith("data:image/png;base64,")
    # The classic .ico with no content-type defaults sensibly.
    uri = await enrich.favicon_data_uri(_C(_Resp(200, b"icobytes", None)), "https://target.example")
    assert uri.startswith("data:image/x-icon;base64,")
    # Non-200, empty, and oversized bodies yield nothing.
    assert await enrich.favicon_data_uri(_C(_Resp(404, b"x", "image/png")), "https://target.example") is None
    assert await enrich.favicon_data_uri(_C(_Resp(200, b"", "image/png")), "https://target.example") is None
    big = b"x" * (enrich.FAVICON_MAX_BYTES + 1)
    assert await enrich.favicon_data_uri(_C(_Resp(200, big, "image/png")), "https://target.example") is None


def test_favicon_fetch_base_uses_the_recorded_scheme():
    """The searched-icon fetch must follow the scheme the seed host actually
    answered on. Hardcoding https makes an http-only host burn the full favicon
    timeout and render no icon, stalling a multi-domain scan."""
    assert enrich.favicon_fetch_base(Host("a.com", scheme="http")) == "http://a.com"
    assert enrich.favicon_fetch_base(Host("b.com", scheme="https")) == "https://b.com"
    # No probe scheme recorded (never reached over HTTP) falls back to https.
    assert enrich.favicon_fetch_base(Host("c.com")) == "https://c.com"


def test_favicon_report_shows_the_searched_icon():
    data_uri = "data:image/png;base64,AAAA"
    res = {"favicon_pivots": {
        111: {"sources": ["example.com", "www.example.com"], "image": data_uri,
              "matches": [{"ip": "203.0.113.9", "hostnames": ["shadow.other.example"],
                           "org": "Acme", "scope": "cross-domain"}]},
        222: {"skipped": 9001, "sources": ["example.com"], "image": data_uri},
    }}
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("example.com")], ["example.com"], res, str(md))
        report.write_html([Host("example.com")], ["example.com"], res, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    # The icon is embedded and attributed to the seed host it came from.
    assert "<th>Icon</th>" in html_text
    assert html_text.count(data_uri) >= 2            # match row + skip line
    assert "served by example.com" in html_text
    assert data_uri in md_text and "served by example.com" in md_text
    # Still filterable, and the skip line still shows.
    assert 'id="t-favicon" data-filterable="1"' in html_text
    assert "9,001" in html_text


async def test_vt_ip_history_is_enriched_and_flags_origin_candidates():
    """A list of past IPs and dates says a domain moved, not what it moved
    between — and an old non-Cloudflare address is the red-team payload."""
    from lrecon import vt as _vt
    vt_intel = {"target.example": {"ip_history": [
        {"ip": "104.16.0.1", "first_seen": "2026-01-01T00:00:00+00:00"},   # Cloudflare
        {"ip": "203.0.113.9", "first_seen": "2024-01-01T00:00:00+00:00"},  # old origin
        {"ip": "198.51.100.5", "first_seen": "2023-01-01T00:00:00+00:00"}, # still live
    ]}}
    payloads = {"104.16.0.1": {"org": "AS13335 Cloudflare, Inc.", "country": "US"},
                "203.0.113.9": {"org": "AS64496 Colo Provider", "country": "DE",
                                "hostname": "old.colo.example"},
                "198.51.100.5": {"asn": {"asn": "AS64497", "name": "Cloud Co"}, "country": "US"}}
    seen = []

    async def fake_ipinfo(client, ip, token):
        seen.append(ip)
        return payloads[ip]

    import lrecon.vt
    orig = lrecon.vt.enrich_ipinfo
    lrecon.vt.enrich_ipinfo = fake_ipinfo
    try:
        # Live set includes a Cloudflare address, so the domain is fronted today.
        n = await _vt.enrich_ip_history(None, vt_intel, None, CF_FALLBACK,
                                        {"target.example": {"198.51.100.5", "104.16.0.9"}})
    finally:
        lrecon.vt.enrich_ipinfo = orig
    assert n == 3 and sorted(seen) == sorted(payloads)          # one lookup per unique IP
    rows = {r["ip"]: r for r in vt_intel["target.example"]["ip_history"]}
    assert rows["104.16.0.1"]["org"] == "Cloudflare, Inc." and rows["104.16.0.1"]["cloudflare"]
    assert rows["104.16.0.1"]["origin_candidate"] is False       # behind the CDN
    assert rows["198.51.100.5"]["origin_candidate"] is False     # still live, nothing stale
    assert rows["198.51.100.5"]["asn"] == "AS64497"              # keyed ipinfo shape
    origin = rows["203.0.113.9"]
    assert origin["origin_candidate"] is True
    assert origin["asn"] == "AS64496" and origin["org"] == "Colo Provider"
    assert origin["rdns"] == "old.colo.example"


async def test_vt_ip_history_enrichment_is_a_no_op_without_history():
    from lrecon import vt as _vt
    assert await _vt.enrich_ip_history(None, {"target.example": {}}, None, [], {}) == 0


async def _enrich_with_stub(vt_intel, live_by_domain, nets=CF_FALLBACK):
    """enrich_ip_history with IPinfo stubbed out — these cases are about the
    origin-candidate logic, not the lookup."""
    import lrecon.vt
    from lrecon import vt as _vt

    async def fake_ipinfo(client, ip, token):
        return {}
    orig = lrecon.vt.enrich_ipinfo
    lrecon.vt.enrich_ipinfo = fake_ipinfo
    try:
        return await _vt.enrich_ip_history(None, vt_intel, None, nets, live_by_domain)
    finally:
        lrecon.vt.enrich_ipinfo = orig


async def test_origin_candidates_need_the_domain_to_be_fronted_today():
    """A domain that isn't behind a CDN has no origin to bypass — every past
    address of one is an ordinary hosting change, not a lead."""
    vt_intel = {"target.example": {"ip_history": [{"ip": "203.0.113.9"}]}}
    await _enrich_with_stub(vt_intel, {"target.example": {"198.51.100.5"}})   # no CF in the live set
    assert vt_intel["target.example"]["origin_check"] == "not_fronted"
    assert vt_intel["target.example"]["ip_history"][0]["origin_candidate"] is False


async def test_origin_candidates_are_skipped_when_fronted_state_is_unknown():
    """--passive-only skips resolution, so there are no live IPs to compare
    against. Flagging everything there would invent leads out of missing data."""
    vt_intel = {"target.example": {"ip_history": [{"ip": "203.0.113.9"}]}}
    await _enrich_with_stub(vt_intel, {})
    assert vt_intel["target.example"]["origin_check"] == "unknown"
    assert vt_intel["target.example"]["ip_history"][0]["origin_candidate"] is False


async def test_one_domains_live_ip_does_not_hide_anothers_stale_record():
    """In a multi-domain scope a shared address is live for one domain and stale
    for another; a pooled live set silently suppressed the second."""
    vt_intel = {"a.com": {"ip_history": [{"ip": "203.0.113.9"}]},
                "b.com": {"ip_history": [{"ip": "203.0.113.9"}]}}
    await _enrich_with_stub(vt_intel, {"a.com": {"104.16.0.1"},              # fronted, stale
                                       "b.com": {"104.16.0.1", "203.0.113.9"}})  # still live
    assert vt_intel["a.com"]["ip_history"][0]["origin_candidate"] is True
    assert vt_intel["b.com"]["ip_history"][0]["origin_candidate"] is False


def test_report_says_why_the_origin_check_did_not_run():
    """An empty column reads as a clean result; for a domain lrecon couldn't
    assess, it isn't one."""
    res = {"vt": {"skipped.com": {"origin_check": "unknown",
                                  "ip_history": [{"ip": "203.0.113.9", "first_seen": "2024"}]},
                  "plain.com": {"origin_check": "not_fronted",
                                "ip_history": [{"ip": "198.51.100.5", "first_seen": "2024"}]}}}
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("target.example")], ["target.example"], res, str(md))
        report.write_html([Host("target.example")], ["target.example"], res, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    for text in (md_text, html_text):
        assert "not run" in text and "skipped.com" in text
        assert "not a clean result" in text
        assert "not applicable" in text and "plain.com" in text


def test_vt_history_renders_org_and_origin_candidates():
    res = {"vt": {"target.example": {"reputation": 0, "ip_history": [
        {"ip": "203.0.113.9", "first_seen": "2024-01-01", "asn": "AS64496",
         "org": "Colo Provider", "country": "DE", "origin_candidate": True},
        {"ip": "104.16.0.1", "first_seen": "2026-01-01", "asn": "AS13335",
         "org": "Cloudflare, Inc.", "country": "US", "cloudflare": True},
    ]}}}
    with tempfile.TemporaryDirectory() as d:
        md, html = Path(d) / "r.md", Path(d) / "r.html"
        report.write_markdown([Host("target.example")], ["target.example"], res, str(md))
        report.write_html([Host("target.example")], ["target.example"], res, str(html))
        md_text, html_text = md.read_text(), html.read_text()
    for text in (md_text, html_text):
        assert "Colo Provider" in text
        assert "AS64496" not in text          # ASN column dropped on request
        assert "origin candidate" in text
        assert "Host" in text                  # the how-to-verify note
    assert "**origin candidate**" in md_text
    assert 'class="bad">origin candidate' in html_text


class _FakeEnumClient:
    """Returns a canned response per URL substring."""
    def __init__(self, routes):
        self.routes, self.calls = routes, []

    async def get(self, url, **kwargs):
        self.calls.append(url)
        for frag, resp in self.routes.items():
            if frag in url:
                return resp
        return _FakeRespText(404, "")


async def test_wayback_uses_https_because_http_is_never_followed():
    """The original URL was http://, web.archive.org 301s to https, and the
    shared enum client is follow_redirects=False — so this source returned zero
    hosts on every target ever scanned."""
    c = _FakeEnumClient({"web.archive.org": _FakeResp(
        200, [["original"], ["https://a.target.example/p"], ["http://b.target.example/"], ["https://z.other.example/"]])})
    out = await sources.enum_wayback(c, "target.example")
    assert out == {"a.target.example", "b.target.example"}
    assert c.calls and c.calls[0].startswith("https://")
    assert not getattr(out, "failed", False)


async def test_blocked_sources_are_reported_as_failed_not_empty():
    """0 hosts from a working source is a fact about the target; 0 from a
    blocked one is a fact about lrecon. The counts alone can't tell them apart."""
    otx = await sources.enum_otx(_FakeEnumClient(
        {"otx.alienvault.com": _FakeRespText(429, "")}), "target.example")
    assert otx == set() and otx.failed and "429" in otx.detail
    # Without a key the message has to name the cause, not just the status.
    assert "OTX_API_KEY" in otx.detail

    anubis = await sources.enum_anubis(_FakeEnumClient(
        {"anubisdb.com": _FakeRespText(503, "")}), "target.example")
    assert anubis == set() and anubis.failed and "503" in anubis.detail

    wayback = await sources.enum_wayback(_FakeEnumClient(
        {"web.archive.org": _FakeRespText(503, "")}), "target.example", attempts=1)
    assert wayback == set() and wayback.failed and "503" in wayback.detail


async def test_otx_sends_the_api_key_when_one_is_configured():
    """OTX refuses anonymous callers outright, so the key is the difference
    between the source working and contributing nothing."""
    seen = {}

    class _C(_FakeEnumClient):
        async def get(self, url, **kwargs):
            seen.update(kwargs.get("headers") or {})
            return await super().get(url, **kwargs)

    c = _C({"otx.alienvault.com": _FakeResp(
        200, {"passive_dns": [{"hostname": "a.target.example"}, {"hostname": "b.other.example"}]})})
    out = await sources.enum_otx(c, "target.example", "tok")
    assert out == {"a.target.example"}
    assert seen.get("X-OTX-API-KEY") == "tok"


async def test_anubis_reads_the_live_host():
    """jldc.me is dead (301 to a bot-blocked host); anubisdb.com is canonical."""
    c = _FakeEnumClient({"anubisdb.com": _FakeResp(
        200, ["*.a.target.example", "b.target.example", "c.other.example"])})
    out = await sources.enum_anubis(c, "target.example")
    assert out == {"a.target.example", "b.target.example"}          # wildcard stripped, scope enforced
    assert not out.failed
    assert c.calls and "anubisdb.com" in c.calls[0]


async def test_wayback_retries_a_429_instead_of_giving_up():
    """429 is the archive's normal response under load, not an exceptional one —
    one of them used to cost the source for the entire run."""
    class _Flaky:
        def __init__(self):
            self.n = 0

        async def get(self, url, **kwargs):
            self.n += 1
            if self.n == 1:
                return _FakeRespText(429, "")
            return _FakeResp(200, [["original"], ["https://a.target.example/p"]])

    c = _Flaky()
    out = await sources.enum_wayback(c, "target.example")
    assert out == {"a.target.example"} and not out.failed and c.n == 2


def test_retry_after_header_is_honoured_when_usable():
    """Retrying sooner than the server asked just earns another 429."""
    assert sources._retry_after_seconds(_FakeRespText(429, "")) is None
    r = _FakeRespText(429, "")
    r.headers = {"retry-after": "5"}
    assert sources._retry_after_seconds(r) == 5.0
    r.headers = {"retry-after": "9999"}
    assert sources._retry_after_seconds(r) == 30.0      # capped
    r.headers = {"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}
    assert sources._retry_after_seconds(r) is None      # date form → backoff


async def test_a_source_with_genuinely_nothing_is_not_marked_failed():
    """The whole point of the distinction — an empty 200 is a real answer."""
    out = await sources.enum_wayback(_FakeEnumClient(
        {"web.archive.org": _FakeResp(200, [["original"]])}), "target.example")
    assert out == set() and not out.failed


async def test_passive_enum_separates_failed_sources_from_empty_ones(monkeypatch):
    async def ok(client, domain):
        return {"a.target.example"}

    async def blocked(client, domain, api_key=None):
        return sources.SourceSet(failed=True, detail="HTTP 403 — blocked")

    async def empty(client, domain):
        return sources.SourceSet()

    monkeypatch.setattr(sources, "enum_certspotter", ok)
    monkeypatch.setattr(sources, "enum_otx", blocked)
    monkeypatch.setattr(sources, "enum_anubis", empty)
    monkeypatch.setattr(sources, "enum_hackertarget", empty)
    monkeypatch.setattr(sources, "enum_wayback", empty)
    monkeypatch.setattr(sources, "enum_subfinder", lambda d: asyncio.sleep(0, result=set()))
    monkeypatch.setattr(sources, "enum_crtsh_best",
                        lambda c, d, use_psql=True: asyncio.sleep(0, result=set()))
    _hs, per_source, failed = await sources.passive_enum(None, ["target.example"], {})
    assert per_source["certspotter"] == 1
    assert list(failed) == ["otx"]                 # not anubis/wayback, which merely found nothing
    assert "403" in failed["otx"]


async def test_a_source_that_worked_for_one_domain_is_not_marked_failed(monkeypatch):
    """One domain's 403 shouldn't indict a source that answered for another."""
    calls = {"n": 0}

    async def flaky(client, domain, api_key=None):
        calls["n"] += 1
        if domain == "bad.example":
            return sources.SourceSet(failed=True, detail="HTTP 403")
        return {"a.good.example"}

    for name in ("enum_certspotter", "enum_anubis", "enum_wayback"):
        monkeypatch.setattr(sources, name, lambda c, d: asyncio.sleep(0, result=set()))
    monkeypatch.setattr(sources, "enum_otx", flaky)
    monkeypatch.setattr(sources, "enum_subfinder", lambda d: asyncio.sleep(0, result=set()))
    monkeypatch.setattr(sources, "enum_crtsh_best",
                        lambda c, d, use_psql=True: asyncio.sleep(0, result=set()))
    _hs, per_source, failed = await sources.passive_enum(None, ["good.example", "bad.example"], {})
    assert per_source["otx"] == 1
    assert "otx" not in failed


def test_hunter_plan_cap_is_read_back_out_of_the_error():
    assert people.hunter_plan_cap(
        "The search results are limited to 10 email addresses on your current plan") == 10
    assert people.hunter_plan_cap("limited to 25 emails") == 25
    assert people.hunter_plan_cap("some other error") is None
    assert people.hunter_plan_cap("") is None


async def test_hunter_retries_at_the_plan_cap():
    """Asking for more than the plan allows is a hard 400, not a truncated
    result — so every search failed and Hunter looked like it had no data."""
    seen = []

    class _C:
        async def get(self, url, **kwargs):
            limit = kwargs["params"]["limit"]
            seen.append(limit)
            if limit > 10:
                return _FakeResp(400, {"errors": [{"details": "The search results are "
                                                              "limited to 10 email addresses "
                                                              "on your current plan"}]})
            return _FakeResp(200, {"data": {"pattern": "{first}",
                                            "emails": [{"value": "a@target.example"}]}})

    pattern, ppl = await people.hunter_domain_search(_C(), "target.example", "k")
    assert seen == [100, 10]                       # asked, then retried at the cap
    assert [p.email for p in ppl] == ["a@target.example"]
    assert pattern == "{first}"


async def test_hunter_does_not_loop_on_an_unparseable_400():
    calls = []

    class _C:
        async def get(self, url, **kwargs):
            calls.append(kwargs["params"]["limit"])
            return _FakeResp(400, {"errors": [{"details": "something else entirely"}]})

    pattern, ppl = await people.hunter_domain_search(_C(), "target.example", "k")
    assert calls == [100] and ppl == [] and pattern is None


def test_extract_emails_keeps_only_in_scope_addresses():
    """A vendor's address in a footer is that vendor's exposure, not the
    client's — collecting it would put out-of-scope people in a deliverable."""
    page = """<a href="mailto:Jane.Doe@target.example">Jane</a> info@target.example
              press@eu.target.example  vendor@other.example  <img src="logo@2x.png">"""
    assert people.extract_emails(page, "target.example") == {
        "jane.doe@target.example", "info@target.example", "press@eu.target.example"}
    # Not a subdomain — the label boundary matters here as much as in enum.
    assert people.extract_emails("a@notx.example", "target.example") == set()
    assert people.extract_emails("", "target.example") == set()


def test_split_role_accounts_separates_shared_mailboxes_from_people():
    """A shared mailbox is exposure worth reporting but nobody to phish, so the
    counts must not be merged."""
    staff, roles = people.split_role_accounts(
        {"jane.doe@target.example", "info@target.example", "noreply@target.example", "bob@target.example"})
    assert staff == ["bob@target.example", "jane.doe@target.example"]
    assert roles == ["info@target.example", "noreply@target.example"]


class _FakeSiteClient:
    """Serves canned page bodies keyed by path; 404s everything else."""
    def __init__(self, pages):
        self.pages, self.calls = pages, []

    async def get(self, url, **kwargs):
        self.calls.append(url)
        path = "/" + url.split("://", 1)[1].split("/", 1)[1] if "/" in url.split("://", 1)[1] else "/"
        body = self.pages.get(path)
        return _FakeRespText(200 if body is not None else 404, body or "")


async def test_scrape_site_emails_reads_the_targets_own_contact_pages():
    c = _FakeSiteClient({"/": "hello", "/contact": "reach jane.doe@target.example or info@target.example",
                         "/about": "bob@target.example and a partner at vendor@other.example"})
    hosts = [Host("target.example", http_status=200, scheme="https")]
    out = await people.scrape_site_emails(c, "target.example", hosts)
    assert out == {"jane.doe@target.example", "info@target.example", "bob@target.example"}


async def test_scrape_site_emails_skips_hosts_that_are_not_live_or_in_scope():
    c = _FakeSiteClient({"/contact": "a@target.example"})
    hosts = [Host("dead.target.example"),                                  # never probed
             Host("wild.target.example", http_status=200, wildcard=True),  # wildcard
             Host("y.com", http_status=200)]                      # out of scope
    assert await people.scrape_site_emails(c, "target.example", hosts) == set()
    assert c.calls == []


async def test_scrape_site_emails_is_bounded():
    """Contact-page discovery, not a crawl — the cost has to stay predictable."""
    c = _FakeSiteClient({})
    hosts = [Host(f"h{i}.target.example", http_status=200, scheme="https") for i in range(20)]
    await people.scrape_site_emails(c, "target.example", hosts, max_hosts=2, max_pages=3)
    assert len(c.calls) == 6


def test_hunter_error_detail_surfaces_hunters_own_explanation():
    """A bare 'HTTP 4xx' throws away the only part of the response that says
    what to do about it."""
    payload = {"errors": [{"id": "forbidden", "details": "You have exhausted your credits"}]}
    assert "exhausted your credits" in people._hunter_error_detail(payload)
    assert people._hunter_error_detail({}) == ""
    assert people._hunter_error_detail(None) == ""


async def test_hunter_reports_a_200_with_no_emails(capsys):
    """A credit-exhausted account and a domain with nothing indexed both return
    200 + zero emails; silence would read as 'no exposure'."""
    class _C:
        async def get(self, url, **kwargs):
            return _FakeResp(200, {"data": {"pattern": None, "emails": [],
                                            "meta": {"results": 0}}})
    pattern, ppl = await people.hunter_domain_search(_C(), "target.example", "k")
    assert ppl == []
    assert "200 but no emails returned" in capsys.readouterr().err.replace("\n", "")


def test_extract_emails_from_text_matches_finds_addresses_at_domain():
    items = [{"text_matches": [{"fragment": "contact John.Smith@target.example or Jane@target.example for access"}]},
             {"text_matches": [{"fragment": "unrelated bob@other.example"}]}]
    out = people._extract_emails_from_text_matches(items, "target.example")
    assert out == {"john.smith@target.example", "jane@target.example"}


def test_extract_emails_from_text_matches_rejects_longer_domain_suffix():
    # alice@target.example.au and alice@x.company are NOT target.example addresses — a missing
    # boundary check after the domain would truncate them into false hits.
    items = [{"text_matches": [{"fragment": "alice@target.example.au reached out, so did bob@x.company"}]}]
    assert people._extract_emails_from_text_matches(items, "target.example") == set()


def test_extract_emails_from_text_matches_accepts_domain_at_string_end_or_before_punctuation():
    items = [{"text_matches": [{"fragment": "contact: alice@target.example."}]},
             {"text_matches": [{"fragment": "bob@target.example"}]}]
    out = people._extract_emails_from_text_matches(items, "target.example")
    assert out == {"alice@target.example", "bob@target.example"}


# --------------------------------------------------------------------------- #
# -iL / --domains-file
# --------------------------------------------------------------------------- #
def test_read_domains_file_skips_blank_lines_and_comments():
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "domains.txt"
        path.write_text("a.com\n# a comment\n\nb.com\n  \nc.com\n")
        assert cli.read_domains_file(str(path)) == ["a.com", "b.com", "c.com"]


def test_merge_domains_dedupes_and_preserves_order():
    assert cli.merge_domains(["c.com"], ["a.com", "b.com", "a.com"]) == ["c.com", "a.com", "b.com"]
    assert cli.merge_domains([], ["a.com"]) == ["a.com"]
    assert cli.merge_domains(["a.com"], []) == ["a.com"]


def test_split_targets_partitions_domains_ips_and_cidrs():
    domains, ips = cli.split_targets(
        ["example.com", "203.0.113.9", "10.0.0.0/30", "1", "sub.example.com"], ip_cap=1024)
    # A bare integer has no '.'/':' so it stays a domain (guards the
    # ip_network("1") -> 0.0.0.1 footgun); real domains stay domains.
    assert domains == ["example.com", "1", "sub.example.com"]
    # A bare IP is one address; a /30 expands to its two usable hosts (.1/.2).
    assert ips == ["203.0.113.9", "10.0.0.1", "10.0.0.2"]


def test_split_targets_handles_ipv6_and_dedupes():
    domains, ips = cli.split_targets(
        ["2001:db8::1", "2001:db8::1", "example.com", "example.com"], ip_cap=1024)
    assert domains == ["example.com"]
    assert ips == ["2001:db8::1"]


def test_split_targets_caps_a_wide_cidr():
    # /24 = 254 usable hosts; the cap must bound the expansion.
    _domains, ips = cli.split_targets(["192.0.2.0/24"], ip_cap=5)
    assert len(ips) == 5
    assert ips[0] == "192.0.2.1"


def test_cli_accepts_an_ip_only_scope(monkeypatch):
    # An IP/CIDR-only invocation must not trip the "provide a domain" guard, and
    # the addresses must land on args.ip_targets (not args.domains).
    captured = {}

    def fake_run(domains, args, keys):
        captured["domains"] = domains
        captured["ip_targets"] = args.ip_targets
        raise SystemExit(0)                             # bail before output writing
    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(sys, "argv",
                        ["lrecon", "--passive-only", "--config", "/nonexistent",
                         "203.0.113.9", "198.51.100.0/30"])
    with pytest.raises(SystemExit):
        cli.main()
    assert captured["domains"] == []                    # nothing domain-scoped
    assert captured["ip_targets"] == ["203.0.113.9", "198.51.100.1", "198.51.100.2"]


def test_cli_mixed_domain_and_ip_scope_keeps_them_separate(monkeypatch):
    captured = {}

    def fake_run(domains, args, keys):
        captured["domains"] = domains
        captured["ip_targets"] = args.ip_targets
        raise SystemExit(0)
    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(sys, "argv",
                        ["lrecon", "--passive-only", "--config", "/nonexistent",
                         "example.com", "203.0.113.9"])
    with pytest.raises(SystemExit):
        cli.main()
    assert captured["domains"] == ["example.com"]       # IP kept out of the domain lane
    assert captured["ip_targets"] == ["203.0.113.9"]


def test_cli_brute_conflicts_with_passive_only(monkeypatch, capsys):
    # --brute sends active DNS at the target's NS — rejected under --passive-only.
    monkeypatch.setattr(sys, "argv", ["lrecon", "--passive-only", "--brute", "target.example"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--brute conflicts with --passive-only" in capsys.readouterr().err


def test_cli_brute_loads_the_bundled_wordlist_into_args(monkeypatch):
    # --brute with no --wordlist loads the bundled default onto args.brute_words.
    captured = {}

    def fake_run(domains, args, keys):
        captured["words"] = args.brute_words
        captured["brute"] = args.brute
        raise SystemExit(0)
    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(sys, "argv",
                        ["lrecon", "--brute", "--config", "/nonexistent", "example.com"])
    with pytest.raises(SystemExit):
        cli.main()
    assert captured["brute"] is True
    assert "www" in captured["words"] and len(captured["words"]) > 20


def test_cli_wayback_paths_conflicts_with_passive_only(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lrecon", "--passive-only", "--wayback-paths", "target.example"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--wayback-paths conflicts with --passive-only" in capsys.readouterr().err


def test_cli_api_scan_conflicts_with_passive_only(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lrecon", "--passive-only", "--api-scan", "target.example"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--api-scan conflicts with --passive-only" in capsys.readouterr().err


def test_cli_brute_bad_wordlist_path_errors(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv",
                        ["lrecon", "--brute", "--wordlist", "/nonexistent/wl.txt", "target.example"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--wordlist" in capsys.readouterr().err


def test_apply_all_flag_enables_osint_checks_not_active_ones():
    args = argparse.Namespace(all=True, buckets=False, dork=False, vt=False, nvd=False,
                              nuclei=False, asn_expand=False, active_ports=False,
                              verify_emails=False, passive_only=False)
    cli.apply_all_flag(args)
    assert args.buckets is True
    assert args.dork is True
    assert args.vt is True
    assert args.nvd is True
    assert args.asn_expand is True
    # active/target-touching checks must never be flipped on by --all —
    # nuclei sends live HTTP requests (including exploit/auth-bypass
    # probes) straight at the target's hosts, same tier as active_ports
    # and verify_emails, and is gated behind `not passive_only` in core.py
    # for exactly that reason.
    assert args.nuclei is False
    assert args.active_ports is False
    assert args.verify_emails is False


def test_apply_all_flag_is_noop_when_not_set():
    args = argparse.Namespace(all=False, buckets=False, dork=False, vt=False, nvd=False,
                              nuclei=False, asn_expand=False)
    cli.apply_all_flag(args)
    assert args.buckets is False
    assert args.dork is False
    assert args.vt is False
    assert args.nvd is False
    assert args.nuclei is False
    assert args.asn_expand is False


def test_all_flag_parses_via_real_argparse_and_expands_correctly(monkeypatch):
    # exercises the real ap.parse_args() -> apply_all_flag() path, not just
    # the pure function in isolation.
    monkeypatch.setattr(sys, "argv", ["lrecon", "--all", "--check-backends"])

    async def fake_selfcheck(active=False):
        return [{"tool": "subfinder", "path": True, "ran": True, "parsed": 1, "note": "ok"}]
    monkeypatch.setattr(cli.backends, "selfcheck", fake_selfcheck)
    cli.main()   # --check-backends returns early, but args are parsed+expanded first


def test_domains_file_missing_raises_cli_error(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["lrecon", "-iL", "/nonexistent/path/domains.txt"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--domains-file" in capsys.readouterr().err


def test_verify_emails_conflicts_with_passive_only(monkeypatch, capsys):
    # --verify-emails opens an SMTP connection to the target's own MX — that
    # must be rejected under --passive-only's zero-target-touch guarantee.
    monkeypatch.setattr(sys, "argv", ["lrecon", "--passive-only", "--verify-emails", "target.example"])
    with pytest.raises(SystemExit):
        cli.main()
    assert "--verify-emails conflicts with --passive-only" in capsys.readouterr().err


def test_cli_no_subcommand_runs_default_recon(monkeypatch):
    # Back-compat: `lrecon example.com` must still route into the flat recon
    # flow, unchanged by the subcommand dispatch.
    called = {}

    def fake_recon(argv=None, emit_dossier=False):
        called["argv"] = argv
        called["emit_dossier"] = emit_dossier
    monkeypatch.setattr(cli, "_recon", fake_recon)
    monkeypatch.setattr(sys, "argv", ["lrecon", "example.com"])
    cli.main()
    assert called["argv"] == ["example.com"]
    assert called["emit_dossier"] is False


def test_cli_dossier_subcommand_sets_emit_flag(monkeypatch):
    called = {}

    def fake_recon(argv=None, emit_dossier=False):
        called["argv"] = argv
        called["emit_dossier"] = emit_dossier
    monkeypatch.setattr(cli, "_recon", fake_recon)
    monkeypatch.setattr(sys, "argv", ["lrecon", "dossier", "--company", "Acme", "acme.example"])
    cli.main()
    assert called["argv"] == ["--company", "Acme", "acme.example"]
    assert called["emit_dossier"] is True


def test_cli_full_report_subcommand_sets_emit_flag(monkeypatch):
    called = {}
    monkeypatch.setattr(cli, "_recon", lambda argv=None, emit_dossier=False: called.update(
        argv=argv, emit=emit_dossier))
    monkeypatch.setattr(sys, "argv", ["lrecon", "full-report", "acme.example"])
    cli.main()
    assert called["emit"] is True


def test_cli_enum_subcommand_dispatches(monkeypatch):
    called = {}
    monkeypatch.setattr(cli, "_cmd_enum", lambda argv: called.update(argv=argv))
    monkeypatch.setattr(sys, "argv", ["lrecon", "enum", "--company", "Acme", "acme.example"])
    cli.main()
    assert called["argv"] == ["--company", "Acme", "acme.example"]


def test_cli_check_llm_early_returns(monkeypatch, capsys):
    # --check-llm probes the backend and exits before recon. Stub the probe.
    async def fake_check(cfg):
        return {"provider": cfg.provider, "model": cfg.model, "base_url": cfg.base_url,
                "reachable": False, "note": "stubbed"}
    monkeypatch.setattr(cli, "_check_llm", fake_check)
    monkeypatch.setattr(sys, "argv", ["lrecon", "--check-llm", "--config", "/nonexistent"])
    cli.main()                                          # must not require a domain
    assert "LLM backend self-check" in capsys.readouterr().err   # log() -> stderr


def test_cli_company_alias_and_domain_merge(monkeypatch):
    # `--company` aliases `--company-name`; `--domain` merges into positional.
    captured = {}

    def fake_run(domains, args, keys):
        captured["domains"] = domains
        captured["company"] = args.company_name
        raise SystemExit(0)                             # bail before output writing
    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(sys, "argv",
                        ["lrecon", "--company", "Acme Corp", "--domain", "b.com",
                         "--passive-only", "--config", "/nonexistent", "a.com"])
    with pytest.raises(SystemExit):
        cli.main()
    assert set(captured["domains"]) == {"a.com", "b.com"}
    assert captured["company"] == "Acme Corp"


def test_apply_pattern_supports_first_last_f_l_tokens():
    assert people._apply_pattern("{first}.{last}", "Jane", "Doe", "target.example") == "jane.doe@target.example"
    assert people._apply_pattern("{f}{last}", "Jane", "Doe", "target.example") == "jdoe@target.example"
    assert people._apply_pattern("{first}{l}", "Jane", "Doe", "target.example") == "janed@target.example"


def test_apply_pattern_unrecognized_token_returns_none():
    assert people._apply_pattern("{middle}.{last}", "Jane", "Doe", "target.example") is None


def test_apply_pattern_missing_name_part_returns_none():
    assert people._apply_pattern("{first}.{last}", "", "Doe", "target.example") is None


def test_generate_candidate_emails_from_names_and_pattern():
    names = [{"name": "Jane Doe", "position": "CTO"}, {"name": "SingleName"}, {"name": None}]
    out = people.generate_candidate_emails(names, "target.example", "{first}.{last}")
    assert len(out) == 1
    p = out[0]
    assert p.email == "jane.doe@target.example"
    assert p.generated is True
    assert p.position == "CTO"
    assert "rocketreach+pattern" in p.source


def test_generate_candidate_emails_no_pattern_yields_nothing():
    assert people.generate_candidate_emails([{"name": "Jane Doe"}], "target.example", None) == []


def test_parse_rocketreach_response_extracts_professional_fields_only():
    data = {"profiles": [
        {"name": "Jane Doe", "current_title": "CTO", "linkedin_url": "https://linkedin.com/in/janedoe",
         "personal_emails": ["jane@gmail.com"], "phones": ["555-1234"]},   # personal fields ignored
        {"full_name": "No Title Guy"},
        {"current_title": "Nameless"},                                    # no name -> skipped
    ]}
    out = people._parse_rocketreach_response(data)
    assert len(out) == 2
    assert out[0] == {"name": "Jane Doe", "position": "CTO",
                      "linkedin_url": "https://linkedin.com/in/janedoe"}
    assert "personal_emails" not in out[0] and "phones" not in out[0]
    assert out[1]["name"] == "No Title Guy"


# --------------------------------------------------------------------------- #
# SMTP RCPT-TO verification
# --------------------------------------------------------------------------- #
class _FakeSMTPReader:
    def __init__(self, lines):
        self._lines = list(lines)

    async def readline(self):
        return self._lines.pop(0) if self._lines else b""


class _FakeSMTPWriter:
    def __init__(self):
        self.sent = []

    def write(self, data):
        self.sent.append(data.decode())

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


class _FakeMX:
    def __init__(self, host, preference=10):
        self.exchange = host + "."
        self.preference = preference


class _FakeResolver:
    def __init__(self, mx_host):
        self._mx_host = mx_host

    async def resolve(self, domain, rtype):
        assert rtype == "MX"
        return [_FakeMX(self._mx_host)]


async def test_smtp_read_response_handles_multiline_continuation():
    reader = _FakeSMTPReader([b"250-mail.target.example\r\n", b"250-PIPELINING\r\n", b"250 8BITMIME\r\n"])
    code = await people._smtp_read_response(reader)
    assert code == 250


async def test_verify_emails_catch_all_domain_marks_everything_inconclusive(monkeypatch):
    reader = _FakeSMTPReader([
        b"220 mail.target.example ESMTP\r\n",           # banner
        b"250 mail.target.example\r\n",                 # EHLO
        b"250 OK\r\n",                          # MAIL FROM
        b"250 OK\r\n",                          # RCPT TO (catch-all probe) -> accepted
        b"221 Bye\r\n",                         # QUIT
    ])
    writer = _FakeSMTPWriter()
    monkeypatch.setattr(people, "get_resolver", lambda ns: _FakeResolver("mail.target.example"))
    async def fake_open_connection(host, port):
        return reader, writer
    monkeypatch.setattr(people.asyncio, "open_connection", fake_open_connection)

    out = await people.verify_emails("target.example", ["jane.doe@target.example", "john@target.example"], None)
    assert out == {"jane.doe@target.example": "catch-all", "john@target.example": "catch-all"}


async def test_verify_emails_distinguishes_valid_and_invalid(monkeypatch):
    reader = _FakeSMTPReader([
        b"220 mail.target.example ESMTP\r\n",           # banner
        b"250 mail.target.example\r\n",                 # EHLO
        b"250 OK\r\n",                          # MAIL FROM
        b"550 No such user\r\n",                # RCPT TO (catch-all probe) -> rejected -> not catch-all
        b"250 OK\r\n",                          # RCPT TO jane.doe@target.example -> valid
        b"550 No such user\r\n",                # RCPT TO nobody@target.example -> invalid
        b"221 Bye\r\n",                         # QUIT
    ])
    writer = _FakeSMTPWriter()
    monkeypatch.setattr(people, "get_resolver", lambda ns: _FakeResolver("mail.target.example"))
    async def fake_open_connection(host, port):
        return reader, writer
    monkeypatch.setattr(people.asyncio, "open_connection", fake_open_connection)

    out = await people.verify_emails("target.example", ["jane.doe@target.example", "nobody@target.example"], None)
    assert out == {"jane.doe@target.example": "valid", "nobody@target.example": "invalid"}


async def test_verify_emails_no_mx_returns_unknown(monkeypatch):
    class _NoMXResolver:
        async def resolve(self, domain, rtype):
            raise Exception("NXDOMAIN")
    monkeypatch.setattr(people, "get_resolver", lambda ns: _NoMXResolver())
    out = await people.verify_emails("target.example", ["jane.doe@target.example"], None)
    assert out == {"jane.doe@target.example": "unknown"}


def test_rcpt_status_only_550_is_definitive_rejection():
    assert people._rcpt_status(250) == "valid"
    assert people._rcpt_status(251) == "valid"
    assert people._rcpt_status(550) == "invalid"
    # temp-fail/greylisting and other policy codes are NOT proof of absence
    assert people._rcpt_status(450) == "unknown"
    assert people._rcpt_status(451) == "unknown"
    assert people._rcpt_status(452) == "unknown"
    assert people._rcpt_status(421) == "unknown"
    assert people._rcpt_status(553) == "unknown"


async def test_verify_emails_greylisted_catchall_probe_stays_unknown(monkeypatch):
    # The catch-all probe itself gets a temp-fail (greylisting) — every real
    # address on this connection would hit the same ambiguity, so results
    # must stay at the "unknown" default rather than being probed further
    # and potentially misclassified.
    reader = _FakeSMTPReader([
        b"220 mail.target.example ESMTP\r\n",           # banner
        b"250 mail.target.example\r\n",                 # EHLO
        b"250 OK\r\n",                          # MAIL FROM
        b"450 Greylisted, try again later\r\n", # RCPT TO (catch-all probe) -> ambiguous
    ])
    writer = _FakeSMTPWriter()
    monkeypatch.setattr(people, "get_resolver", lambda ns: _FakeResolver("mail.target.example"))
    async def fake_open_connection(host, port):
        return reader, writer
    monkeypatch.setattr(people.asyncio, "open_connection", fake_open_connection)

    out = await people.verify_emails("target.example", ["jane.doe@target.example"], None)
    assert out == {"jane.doe@target.example": "unknown"}
    # no RCPT TO was sent for the real candidate — only the catch-all probe
    rcpt_lines = [s for s in writer.sent if s.startswith("RCPT")]
    assert len(rcpt_lines) == 1


async def test_verify_emails_non_550_rejection_is_unknown_not_invalid(monkeypatch):
    reader = _FakeSMTPReader([
        b"220 mail.target.example ESMTP\r\n",           # banner
        b"250 mail.target.example\r\n",                 # EHLO
        b"250 OK\r\n",                          # MAIL FROM
        b"550 No such user\r\n",                # RCPT TO (catch-all probe) -> definitive reject
        b"452 Too many recipients\r\n",         # RCPT TO jane.doe@target.example -> temp-fail, not definitive
        b"221 Bye\r\n",                         # QUIT
    ])
    writer = _FakeSMTPWriter()
    monkeypatch.setattr(people, "get_resolver", lambda ns: _FakeResolver("mail.target.example"))
    async def fake_open_connection(host, port):
        return reader, writer
    monkeypatch.setattr(people.asyncio, "open_connection", fake_open_connection)

    out = await people.verify_emails("target.example", ["jane.doe@target.example"], None)
    assert out == {"jane.doe@target.example": "unknown"}


# --------------------------------------------------------------------------- #
# On-boot API key verification
# --------------------------------------------------------------------------- #
class _FakeKeyCheckClient:
    """Routes GET requests to canned responses by URL substring."""
    def __init__(self, responses: dict):
        self._responses = responses
        self.calls = []

    async def get(self, url, params=None, headers=None, timeout=None):
        self.calls.append(url)
        for needle, resp in self._responses.items():
            if needle in url:
                return resp
        return _FakeResp(404)


async def test_verify_keys_marks_ready_and_invalid_and_nulls_bad_keys():
    client = _FakeKeyCheckClient({
        "shodan.io/api-info": _FakeResp(200, {"query_credits": 100}),
        "ipinfo.io": _FakeResp(401),
        "api.github.com/user": _FakeResp(200, {"login": "octocat"}),
        "hunter.io/v2/account": _FakeResp(401),
        "rocketreach.co": _FakeResp(200, {}),
    })
    keys = {"shodan": "sk", "ipinfo": "ik", "github": "gk", "hibp": "hk",
            "hunter": "hnk", "rocketreach": "rrk"}
    await core.verify_keys(client, keys)
    assert keys["shodan"] == "sk"                 # 200 -> kept
    assert keys["ipinfo"] is None                 # 401 -> nulled
    assert keys["github"] == "gk"                 # 200 -> kept
    assert keys["hunter"] is None                 # 401 -> nulled
    assert keys["rocketreach"] == "rrk"            # 200 -> kept
    assert keys["hibp"] == "hk"                    # never touched (keyless endpoint, not checked)


async def test_verify_keys_ipinfo_error_in_200_body_counts_as_invalid():
    # IPinfo sometimes returns HTTP 200 with an {"error": ...} body for a bad token.
    client = _FakeKeyCheckClient({"ipinfo.io": _FakeResp(200, {"error": {"title": "Wrong Token"}})})
    keys = {"shodan": None, "ipinfo": "bad", "github": None, "hibp": None,
            "hunter": None, "rocketreach": None}
    await core.verify_keys(client, keys)
    assert keys["ipinfo"] is None


async def test_verify_keys_skips_unconfigured_services():
    client = _FakeKeyCheckClient({})
    keys = {"shodan": None, "ipinfo": None, "github": None, "hibp": None,
            "hunter": None, "rocketreach": None}
    await core.verify_keys(client, keys)
    assert client.calls == []                     # nothing configured -> zero requests made


async def test_verify_keys_check_failure_does_not_null_the_key():
    # A network error/timeout during the check isn't proof the key is bad —
    # only an explicit 401/403 should null it out.
    class _RaisingClient:
        async def get(self, *a, **kw):
            raise TimeoutError("connect timed out")
    keys = {"shodan": "sk", "ipinfo": None, "github": None, "hibp": None,
            "hunter": None, "rocketreach": None}
    await core.verify_keys(_RaisingClient(), keys)
    assert keys["shodan"] == "sk"


# --------------------------------------------------------------------------- #
# LLM abstraction layer (lrecon/llm.py)
# --------------------------------------------------------------------------- #
class _FakeLLMResp:
    def __init__(self, data, status=200):
        self._d = data
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def json(self):
        return self._d


class _FakeLLMClient:
    """Records the last POST and replays a canned JSON body. `fail_times`
    raises before succeeding, to exercise retry/backoff."""
    def __init__(self, data, fail_times=0):
        self.data = data
        self.fail_times = fail_times
        self.calls = 0
        self.last = None

    async def post(self, url, headers=None, json=None, timeout=None):
        self.calls += 1
        self.last = {"url": url, "headers": headers or {}, "json": json}
        if self.calls <= self.fail_times:
            raise ConnectionError("boom")
        return _FakeLLMResp(self.data)


def _no_sleep(monkeypatch):
    async def _s(*a, **k):
        return None
    monkeypatch.setattr(llm.asyncio, "sleep", _s)


async def test_llm_openai_compat_shapes_request_and_reads_choice():
    c = _FakeLLMClient({"choices": [{"message": {"content": " hi there "}}]})
    cfg = llm.LLMConfig(provider="ollama", model="llama3.1")
    out = await llm.complete(c, cfg, [{"role": "user", "content": "q"}])
    assert out == "hi there"
    assert c.last["url"].endswith("/chat/completions")
    assert c.last["json"]["model"] == "llama3.1"
    assert "Authorization" not in c.last["headers"]     # local, no key


async def test_llm_openai_compat_sends_bearer_when_keyed():
    c = _FakeLLMClient({"choices": [{"message": {"content": "x"}}]})
    cfg = llm.LLMConfig(provider="openai", model="gpt-4o", api_key="sk-abc")
    await llm.complete(c, cfg, [{"role": "user", "content": "q"}])
    assert c.last["headers"]["Authorization"] == "Bearer sk-abc"


async def test_llm_anthropic_uses_system_field_and_headers():
    c = _FakeLLMClient({"content": [{"type": "text", "text": "ans"}], "stop_reason": "end_turn"})
    cfg = llm.LLMConfig(provider="anthropic", model="claude-opus-5", api_key="k")
    out = await llm.complete(c, cfg, [{"role": "system", "content": "sys"},
                                      {"role": "user", "content": "hi"}])
    assert out == "ans"
    assert c.last["url"].endswith("/messages")
    assert c.last["headers"]["x-api-key"] == "k"
    assert c.last["headers"]["anthropic-version"] == "2023-06-01"
    assert c.last["json"]["system"] == "sys"            # system split out of messages
    assert all(m["role"] != "system" for m in c.last["json"]["messages"])


async def test_llm_google_folds_system_into_first_user_turn():
    c = _FakeLLMClient({"candidates": [{"content": {"parts": [{"text": "g"}]}}]})
    cfg = llm.LLMConfig(provider="google", model="gemini-1.5-flash", api_key="gk")
    out = await llm.complete(c, cfg, [{"role": "system", "content": "SYS"},
                                      {"role": "user", "content": "hi"}])
    assert out == "g"
    # Key rides the x-goog-api-key header, never the request URL (log-safety).
    assert "generateContent" in c.last["url"] and "key=gk" not in c.last["url"]
    assert c.last["headers"]["x-goog-api-key"] == "gk"
    assert c.last["json"]["contents"][0]["parts"][0]["text"].startswith("SYS")


async def test_llm_unknown_provider_returns_none():
    cfg = llm.LLMConfig(provider="nope", model="m")
    assert await llm.complete(_FakeLLMClient({}), cfg, [{"role": "user", "content": "q"}]) is None


async def test_llm_retries_then_succeeds(monkeypatch):
    _no_sleep(monkeypatch)
    c = _FakeLLMClient({"choices": [{"message": {"content": "ok"}}]}, fail_times=2)
    cfg = llm.LLMConfig(provider="ollama", model="m")
    out = await llm.complete(c, cfg, [{"role": "user", "content": "q"}])
    assert out == "ok"
    assert c.calls == 3                                 # 2 failures + 1 success


async def test_llm_falls_back_to_secondary_provider(monkeypatch):
    _no_sleep(monkeypatch)

    # Primary always fails; fallback (a different provider) answers. Because
    # both go through the same fake client, distinguish by the response shape:
    # the fake returns an OpenAI-style body, which only the compat adapter reads.
    class _PrimaryFails:
        def __init__(self):
            self.calls = 0

        async def post(self, url, headers=None, json=None, timeout=None):
            self.calls += 1
            if "/messages" in url:                      # anthropic primary
                raise ConnectionError("down")
            return _FakeLLMResp({"choices": [{"message": {"content": "from-fallback"}}]})

    fb = llm.LLMConfig(provider="ollama", model="local")
    cfg = llm.LLMConfig(provider="anthropic", model="claude-opus-5", api_key="k", fallback=fb)
    out = await llm.complete(_PrimaryFails(), cfg, [{"role": "user", "content": "q"}])
    assert out == "from-fallback"


def test_llm_config_per_module_overrides():
    cfg = llm.LLMConfig(provider="ollama", model="base", temperature=0.2, max_tokens=1024,
                        per_module={"news": {"model": "fast", "max_tokens": 256}})
    assert cfg.for_module("news") == {"model": "fast", "temperature": 0.2, "max_tokens": 256}
    assert cfg.for_module("dossier") == {"model": "base", "temperature": 0.2, "max_tokens": 1024}
    assert cfg.for_module(None)["model"] == "base"


def test_llm_config_is_cloud_flag():
    assert llm.LLMConfig(provider="ollama").is_cloud is False
    assert llm.LLMConfig(provider="lmstudio").is_cloud is False
    assert llm.LLMConfig(provider="anthropic").is_cloud is True
    assert llm.LLMConfig(provider="openai").is_cloud is True


def test_llm_config_from_keys_selects_provider_key():
    keys = {"llm": {"provider": "anthropic", "model": "claude-opus-5"},
            "openai": "o", "anthropic": "a", "google_ai": "g"}
    cfg = llm.config_from_keys(keys)
    assert cfg.provider == "anthropic" and cfg.api_key == "a"
    # default when nothing configured -> local ollama, no key
    cfg2 = llm.config_from_keys({"llm": None})
    assert cfg2.provider == "ollama" and cfg2.api_key is None


def test_llm_config_defaults_local_base_urls():
    assert "11434" in llm.LLMConfig(provider="ollama").base_url
    assert "1234" in llm.LLMConfig(provider="lmstudio").base_url
    assert llm.LLMConfig(provider="anthropic").base_url.endswith("anthropic.com/v1")


async def test_check_llm_reports_reachability(monkeypatch):
    _no_sleep(monkeypatch)                              # skip retry backoff on the dead-client path
    c = _FakeLLMClient({"choices": [{"message": {"content": "ok"}}]})
    row = await llm.check_llm(c, llm.LLMConfig(provider="ollama", model="m"))
    assert row["reachable"] is True and row["provider"] == "ollama"

    class _Dead:
        async def post(self, *a, **k):
            raise ConnectionError("nope")
    row2 = await llm.check_llm(_Dead(), llm.LLMConfig(provider="ollama", model="m"))
    assert row2["reachable"] is False


# --------------------------------------------------------------------------- #
# Factual news / company-intel (lrecon/news.py) — no pretext scoring
# --------------------------------------------------------------------------- #
def test_news_parse_summary_variants():
    fenced = news._parse_summary('```json\n{"summary":"s","events":[{"bucket":"m&a","description":"d"}]}\n```')
    assert fenced["summary"] == "s"
    assert fenced["events"][0]["bucket"] == "m&a"
    # bogus bucket normalized to "other"
    prose = news._parse_summary('note: {"summary":"x","events":[{"bucket":"zzz","description":"d"}]} end')
    assert prose["events"][0]["bucket"] == "other"
    assert news._parse_summary("no json") == {}
    assert news._parse_summary("") == {}


def test_news_summary_output_has_no_pretext_fields():
    # Guard the scope boundary: whatever the model returns, the parsed shape
    # exposes only neutral factual fields — never a pretext/lure/score field.
    parsed = news._parse_summary(
        '{"summary":"s","events":[{"bucket":"exec-change","description":"CFO left",'
        '"pretext_potential":"HIGH","lure":"click here"}]}')
    ev = parsed["events"][0]
    assert set(ev.keys()) == {"bucket", "description", "date", "source"}
    assert "pretext_potential" not in ev and "lure" not in ev


async def test_news_edgar_parse_and_company_intel(monkeypatch):
    edgar = {"hits": {"hits": [
        {"_source": {"display_names": ["ACME CORP  (CIK 0000123)"], "file_type": "8-K",
                     "file_date": "2026-01-15", "ciks": ["0000123"], "adsh": "0001-23-000045"}},
    ]}}

    class _C:
        async def get(self, url, params=None, headers=None, timeout=None):
            return _FakeLLMResp(edgar)
    filings = await news.edgar_recent_filings(_C(), "Acme Corp")
    assert filings and filings[0]["form"] == "8-K" and filings[0]["date"] == "2026-01-15"

    # company_intel with a stubbed LLM summarizer
    async def fake_complete(client, cfg, messages, module=None, **kw):
        return '{"summary":"Acme makes widgets.","events":[{"bucket":"product","description":"launched X"}]}'
    monkeypatch.setattr(news.llm, "complete", fake_complete)

    class _C2:
        async def get(self, url, params=None, headers=None, timeout=None):
            return _FakeLLMResp(edgar)
    out = await news.company_intel(_C2(), "Acme Corp", "acme.example",
                                   llm.LLMConfig(provider="ollama", model="m"))
    assert out["summary"] == "Acme makes widgets."
    assert out["events"][0]["bucket"] == "product"


async def test_news_company_intel_empty_when_nothing_found(monkeypatch):
    class _C:
        async def get(self, url, params=None, headers=None, timeout=None):
            return _FakeLLMResp({"hits": {"hits": []}})
    out = await news.company_intel(_C(), "Nobody Ltd", "nobody.com",
                                   llm.LLMConfig(provider="ollama", model="m"))
    assert out["summary"] is None and out["events"] == []


# --------------------------------------------------------------------------- #
# Dossier generator (lrecon/dossier.py)
# --------------------------------------------------------------------------- #
def _synthetic_res():
    h = Host("www.acme.example", ips=["1.2.3.4"], tech=["nginx", "React"], server="nginx",
             http_status=200, scheme="https", tech_confirmed=True)
    return {
        "hosts": [h],
        "mail_infra": {"acme.example": [{"host": "mx.acme.example", "provider": "Google Workspace",
                                     "priority": 10}]},
        "dns": {"acme.example": {"ns": ["ns1.acme.example"]}},
        "whois": {"acme.example": {"registrant_org": "Acme Corp", "registrar": "MarkMonitor"}},
        "entry_points": [{"type": "auth-surface", "target": "sso.acme.example",
                          "severity": "info", "summary": "OIDC exposed — Okta"}],
        "auth_surface": [{"host": "sso.acme.example", "idp": "Okta",
                          "issuer": "https://acme.okta.com",
                          "oidc_config_url": "https://sso.acme.example/.well-known/openid-configuration"}],
        "people": [Person(email="jane@acme.example", name="Jane Doe", position="CTO",
                          source={"hunter"})],
    }


async def test_build_dossier_structured_only_without_llm():
    d = await dossier.build_dossier(None, _synthetic_res(), ["acme.example"], "Acme Corp",
                                    llm_cfg=None, news=None)
    assert d["generated_with_llm"] is False
    assert d["company_profile"]["narrative"] is None
    assert d["tech_stack"]["data"]["web_tech"] == ["React", "nginx"]
    assert d["tech_stack"]["data"]["mail_collab_providers"] == ["Google Workspace"]
    assert d["tech_stack"]["data"]["web_tech_confirmed_live"] == ["React", "nginx"]
    assert d["auth_surface"]["data"][0]["idp"] == "Okta"
    assert d["people"]["data"][0]["email"] == "jane@acme.example"


async def test_build_dossier_with_llm_adds_narrative(monkeypatch):
    async def fake_complete(client, cfg, messages, module=None, **kw):
        return f"narrative for {module}"
    monkeypatch.setattr(dossier.llm, "complete", fake_complete)
    news_intel = {"summary": "Acme makes widgets.",
                  "events": [{"bucket": "m&a", "description": "Acquired Foo", "date": "2026-01"}]}
    d = await dossier.build_dossier(object(), _synthetic_res(), ["acme.example"], "Acme Corp",
                                    llm_cfg=llm.LLMConfig(provider="ollama", model="m"),
                                    news=news_intel)
    assert d["generated_with_llm"] is True
    assert d["company_profile"]["narrative"] == "narrative for dossier"
    assert d["company_profile"]["data"]["news_summary"] == "Acme makes widgets."
    assert d["company_profile"]["data"]["recent_events"][0]["bucket"] == "m&a"


async def test_dossier_writers_json_and_markdown():
    import json as _json
    d = await dossier.build_dossier(None, _synthetic_res(), ["acme.example"], "Acme Corp", llm_cfg=None)
    with tempfile.TemporaryDirectory() as td:
        jp = Path(td) / "d.dossier.json"
        mp = Path(td) / "d.dossier.md"
        dossier.write_dossier_json(d, str(jp))
        dossier.write_dossier_md(d, str(mp))
        parsed = _json.loads(jp.read_text())          # valid machine-readable JSON
        assert parsed["company"] == "Acme Corp"
        md = mp.read_text()
    assert "# Target dossier — Acme Corp" in md
    assert "Google Workspace" in md
    assert "sso.acme.example" in md
    assert "jane@acme.example" in md
    assert "structured findings only" in md            # no-LLM note present


# --------------------------------------------------------------------------- #
# Passive auth-surface mapping (lrecon/intel.py)
# --------------------------------------------------------------------------- #
class _AuthResp:
    def __init__(self, status, data, url):
        self.status_code = status
        self._d = data
        self.url = url

    def json(self):
        if self._d is None:
            raise ValueError("no json")
        return self._d


class _AuthClient:
    def __init__(self, resp):
        self.resp = resp

    async def get(self, url, timeout=None, follow_redirects=None):
        return self.resp


async def test_auth_surface_okta_fingerprint():
    oidc = {"issuer": "https://login.example.com",
            "authorization_endpoint": "https://example.okta.com/oauth2/v1/authorize",
            "token_endpoint": "https://example.okta.com/oauth2/v1/token",
            "jwks_uri": "https://example.okta.com/oauth2/v1/keys"}
    out = await intel.auth_surface(_AuthClient(_AuthResp(200, oidc, "https://sso.example.com/x")),
                                   "sso.example.com")
    assert out["idp"] == "Okta"
    assert out["issuer"] == "https://login.example.com"
    assert "authorization_endpoint" in out["endpoints"]


async def test_auth_surface_entra_fingerprint():
    oidc = {"issuer": "https://login.microsoftonline.com/TENANT/v2.0",
            "authorization_endpoint": "https://login.microsoftonline.com/TENANT/oauth2/v2.0/authorize"}
    out = await intel.auth_surface(_AuthClient(_AuthResp(200, oidc, "x")), "login.example.com")
    assert out["idp"] == "Microsoft Entra ID"


async def test_auth_surface_unknown_idp_still_reports_endpoint():
    oidc = {"issuer": "https://idp.internal.example.com",
            "authorization_endpoint": "https://idp.internal.example.com/authorize"}
    out = await intel.auth_surface(_AuthClient(_AuthResp(200, oidc, "x")), "idp.example.com")
    assert out["idp"] is None                          # unrecognized IdP, but still surfaced
    assert out["issuer"] == "https://idp.internal.example.com"


async def test_auth_surface_empty_on_non_200_or_no_issuer():
    assert await intel.auth_surface(_AuthClient(_AuthResp(404, None, "x")), "target.example") == {}
    assert await intel.auth_surface(_AuthClient(_AuthResp(200, {"foo": "bar"}, "x")), "target.example") == {}


async def test_auth_surface_empty_on_exception():
    class _Boom:
        async def get(self, *a, **k):
            raise ConnectionError("refused")
    assert await intel.auth_surface(_Boom(), "target.example") == {}


def test_summarize_entry_points_includes_auth_surface():
    auth = [{"host": "sso.acme.example", "idp": "Okta", "issuer": "https://acme.okta.com"}]
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, auth)
    assert len(eps) == 1
    assert eps[0]["type"] == "auth-surface"
    assert eps[0]["severity"] == "info"
    assert "Okta" in eps[0]["summary"]
    assert eps[0]["attck"] == "T1590"


def test_summarize_entry_points_auth_surface_ranks_below_actionable():
    hosts = [Host("a.acme.example", takeover="unclaimed-service signature matched: s3")]
    auth = [{"host": "sso.acme.example", "idp": "Okta", "issuer": "i"}]
    eps = intel.summarize_entry_points(hosts, {}, [], {}, [], [], None, auth)
    # critical takeover first, info auth-surface last
    assert eps[0]["type"] == "subdomain-takeover"
    assert eps[-1]["type"] == "auth-surface"


def _whois_with_expiry(days_from_now):
    from datetime import datetime, timezone, timedelta
    exp = (datetime.now(timezone.utc) + timedelta(days=days_from_now)).isoformat()
    w = intel.empty_whois_entry()
    w.update({"expires": exp, "registrar": "Example Registrar"})
    return w


def test_summarize_entry_points_whois_expiring_within_30_days_is_medium():
    whois = {"acme.example": _whois_with_expiry(20)}
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None, whois=whois)
    assert len(eps) == 1
    assert eps[0]["type"] == "whois-domain-expiring"
    assert eps[0]["severity"] == "medium"
    assert eps[0]["target"] == "acme.example"
    assert "Example Registrar" in eps[0]["summary"]
    assert eps[0]["attck"] == "T1590.001"


def test_summarize_entry_points_whois_expiring_within_7_days_is_high():
    whois = {"acme.example": _whois_with_expiry(3)}
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None, whois=whois)
    assert len(eps) == 1
    assert eps[0]["type"] == "whois-domain-expiring"
    assert eps[0]["severity"] == "high"


def test_summarize_entry_points_whois_already_expired_is_high():
    whois = {"acme.example": _whois_with_expiry(-5)}
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None, whois=whois)
    assert len(eps) == 1
    assert eps[0]["type"] == "whois-domain-expired"
    assert eps[0]["severity"] == "high"
    assert "takeover" in eps[0]["summary"].lower()


def test_summarize_entry_points_whois_far_future_expiry_no_finding():
    whois = {"acme.example": _whois_with_expiry(365)}
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None, whois=whois)
    assert eps == []


def test_summarize_entry_points_whois_registrant_exposed_when_privacy_off():
    w = intel.empty_whois_entry()
    w.update({"privacy_protected": False, "registrant_name": "Jane Admin",
              "registrant_org": "Acme Inc"})
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None, whois={"acme.example": w})
    assert len(eps) == 1
    assert eps[0]["type"] == "whois-registrant-exposed"
    assert eps[0]["severity"] == "info"
    assert "Jane Admin" in eps[0]["summary"]
    assert eps[0]["attck"] == "T1591"


def test_summarize_entry_points_whois_no_registrant_finding_when_privacy_on_or_unknown():
    private = intel.empty_whois_entry()
    private.update({"privacy_protected": True, "registrant_org": "Privacy Service"})
    unknown = intel.empty_whois_entry()
    unknown.update({"privacy_protected": None, "registrant_name": "Someone"})
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None,
                                       whois={"a.com": private, "b.com": unknown})
    assert eps == []


def test_summarize_entry_points_whois_defaults_to_none_backward_compatible():
    # Pre-existing positional arity (no whois arg) must still work, no WHOIS finding.
    assert intel.summarize_entry_points([], {"detected": False, "candidates": {}},
                                        [], {}, [], []) == []


def test_summarize_entry_points_whois_expired_ranks_above_registrant_exposed():
    expired = _whois_with_expiry(-1)
    exposed = intel.empty_whois_entry()
    exposed.update({"privacy_protected": False, "registrant_name": "Jane Admin"})
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None,
                                       whois={"a.com": expired, "b.com": exposed})
    assert [e["type"] for e in eps] == ["whois-domain-expired", "whois-registrant-exposed"]


def test_days_to_expiry_handles_naive_timezoneless_date():
    # Fallback WHOIS/VT tiers emit date-only strings like "2026-08-15"; these
    # parse to a naive datetime and must not raise/return None (regression).
    from datetime import datetime, timezone, timedelta
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).date().isoformat()
    days = intel._days_to_expiry(soon)
    assert days is not None
    assert 8 <= days <= 10


def test_summarize_entry_points_whois_finding_from_naive_date_only_expiry():
    from datetime import datetime, timezone, timedelta
    soon = (datetime.now(timezone.utc) + timedelta(days=5)).date().isoformat()  # no tz
    w = intel.empty_whois_entry()
    w.update({"expires": soon, "registrar": "Namecheap", "source": "whois43"})
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], None, None, whois={"acme.example": w})
    assert len(eps) == 1
    assert eps[0]["type"] == "whois-domain-expiring"


# --------------------------------------------------------------------------- #
# Tracking-pixel extraction + in-scope correlation (#14, keyless)
# --------------------------------------------------------------------------- #
def test_extract_tracking_ids_pulls_ga_gtm_and_fb():
    from lrecon.pixels import extract_tracking_ids
    body = """
    <script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123XYZ"></script>
    <script>gtag('config','UA-1234567-8');</script>
    <!-- Google Tag Manager --><script>(function(w,d){})(window,document,'GTM-ABCD123');</script>
    <script>fbq('init', '1234567890123456');</script>
    """
    out = extract_tracking_ids(body)
    assert "G-ABC123XYZ" in out["ga"] and "UA-1234567-8" in out["ga"]
    assert out["gtm"] == ["GTM-ABCD123"]
    assert out["fb"] == ["1234567890123456"]


def test_extract_tracking_ids_quiet_on_plain_page():
    from lrecon.pixels import extract_tracking_ids
    assert extract_tracking_ids("<html><body>hello, no analytics here</body></html>") == {}
    assert extract_tracking_ids("") == {}
    assert extract_tracking_ids(None) == {}


def test_correlate_tracking_ids_groups_shared_and_drops_singletons():
    a = Host(subdomain="a.example.com"); a.tracking_ids = {"gtm": ["GTM-SHARED1"], "ga": ["G-ONLYA0000"]}
    b = Host(subdomain="b.example.com"); b.tracking_ids = {"gtm": ["GTM-SHARED1"]}
    c = Host(subdomain="c.example.com")  # no tracking IDs at all
    corr = intel.correlate_tracking_ids([a, b, c])
    # shared GTM groups both hosts, sorted; the GA seen on one host only is dropped
    assert corr == {"GTM-SHARED1": ["a.example.com", "b.example.com"]}
    assert "G-ONLYA0000" not in corr


# --------------------------------------------------------------------------- #
# Composite attack-surface score (#13)
# --------------------------------------------------------------------------- #
def test_risk_score_ranks_entry_point_host_above_headers_only():
    # A host with a critical + high entry point (e.g. KEV CVE + leaked secret).
    hot = Host(subdomain="hot.example.com", http_status=200, scheme="https", waf="Cloudflare")
    hot_eps = [{"severity": "critical", "target": "hot.example.com"},
               {"severity": "high", "target": "hot.example.com (aws)"}]
    hot_score, hot_factors = intel.risk_score(hot, hot_eps)

    # A live host with only missing security headers — real but far lower.
    cold = Host(subdomain="cold.example.com", http_status=200, scheme="https",
                sec_headers={"server": "nginx"})  # truthy but no protections set
    cold_score, cold_factors = intel.risk_score(cold, [])

    assert hot_score == 40 + 25              # critical + high, WAF present so no +3
    assert cold_score > 0 and hot_score > cold_score
    # Factors name the contributors, so the score is auditable.
    assert any("critical entry point" in f for f in hot_factors)
    assert any("missing security header" in f for f in cold_factors)


def test_risk_score_clean_host_scores_zero_and_caps_at_100():
    clean = Host(subdomain="clean.example.com", http_status=200, scheme="https",
                 waf="Akamai", sec_headers={"hsts": True, "csp": "default-src 'self'",
                 "x_content_type_options": "nosniff", "x_frame_options": "DENY",
                 "referrer_policy": "no-referrer", "permissions_policy": "geolocation=()"})
    score, factors = intel.risk_score(clean, [])
    assert score == 0 and factors == []

    # Many critical entry points still cap at 100, not run away.
    loud = Host(subdomain="loud.example.com")
    eps = [{"severity": "critical", "target": "loud.example.com"}] * 5
    capped, _ = intel.risk_score(loud, eps)
    assert capped == 100


def test_risk_score_counts_non_web_ports_and_missing_waf():
    h = Host(subdomain="svc.example.com", http_status=200, scheme="https",
             ports=[80, 443, 22, 3306])  # 22 and 3306 are non-web
    score, factors = intel.risk_score(h, [])
    # +8 non-web ports, +3 no WAF (live web host, waf unset), +0 headers (none probed)
    assert score == 8 + 3
    assert any("non-web port" in f for f in factors)
    assert any("no WAF" in f for f in factors)


def test_entry_points_for_host_matches_own_targets_only():
    h = Host(subdomain="app.example.com")
    eps = [
        {"target": "app.example.com", "severity": "high"},          # exact
        {"target": "app.example.com/admin", "severity": "high"},    # path
        {"target": "app.example.com (stripe)", "severity": "high"}, # qualifier
        {"target": "other.example.com", "severity": "critical"},    # different host
        {"target": "example.com", "severity": "medium"},            # domain-level
    ]
    mine = intel.entry_points_for_host(h, eps)
    assert len(mine) == 3
    assert all(m["target"].startswith("app.example.com") for m in mine)


# --------------------------------------------------------------------------- #
# Handoff command pack + screenshot embedding (#15)
# --------------------------------------------------------------------------- #
def test_write_handoff_emits_commands_ordered_by_risk():
    hot = Host(subdomain="hot.example.com", http_status=200, scheme="https",
               ips=["10.0.0.1"], ports=[443, 22])
    hot.risk_score = 65
    cold = Host(subdomain="cold.example.com", http_status=200, scheme="https", ips=["10.0.0.2"])
    cold.risk_score = 5
    dead = Host(subdomain="dead.example.com")            # not live → excluded
    wild = Host(subdomain="*.example.com", http_status=200, wildcard=True)  # excluded
    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "r.handoff.sh"
        n = report.write_handoff([cold, hot, dead, wild], str(path))
        text = path.read_text()
    assert n == 2
    # Highest risk first.
    assert text.index("hot.example.com") < text.index("cold.example.com")
    # Each live host gets nmap/ffuf/nuclei; nmap scopes to the found ports and IP.
    assert "nmap -sV -Pn -p 22,443 10.0.0.1" in text
    assert "ffuf -u https://hot.example.com/FUZZ" in text
    assert "nuclei -u https://hot.example.com" in text
    # Excluded hosts don't appear.
    assert "dead.example.com" not in text and "*.example.com" not in text


def test_write_html_embeds_screenshot_when_present_and_omits_when_absent():
    h = Host(subdomain="a.example.com", http_status=200, scheme="https")
    res = {"entry_points": []}
    with tempfile.TemporaryDirectory() as d:
        shots = Path(d) / "shots"
        shots.mkdir()
        # screenshot_hosts names the file from the live URL, same transform.
        (shots / "a.example.com.png").write_bytes(b"\x89PNG\r\n\x1a\nfake-image-bytes")
        out = Path(d) / "r.html"

        report.write_html([h], ["example.com"], res, str(out), shots_dir=str(shots))
        with_shot = out.read_text()
        report.write_html([h], ["example.com"], res, str(out), shots_dir=None)
        without_shot = out.read_text()
    assert "data:image/png;base64," in with_shot
    assert 'id="shots"' in with_shot
    assert "data:image/png;base64," not in without_shot
    assert 'id="shots"' not in without_shot


def test_write_html_skips_oversize_screenshot():
    h = Host(subdomain="big.example.com", http_status=200, scheme="https")
    res = {"entry_points": []}
    with tempfile.TemporaryDirectory() as d:
        shots = Path(d) / "shots"
        shots.mkdir()
        (shots / "big.example.com.png").write_bytes(b"x" * (report.SCREENSHOT_MAX_BYTES + 1))
        out = Path(d) / "r.html"
        report.write_html([h], ["example.com"], res, str(out), shots_dir=str(shots))
        html = out.read_text()
    # Over the cap → not embedded, and with no other shots the section is omitted.
    assert "data:image/png;base64," not in html
    assert 'id="shots"' not in html


# --------------------------------------------------------------------------- #
# Security hardening (audit follow-up, PR A)
# --------------------------------------------------------------------------- #
def test_csv_safe_defuses_formula_leaders():
    from lrecon.report import _csv_safe
    for bad in ("=HYPERLINK(\"http://x\")", "+1+2", "-2+3", "@SUM(A1)", "\tcmd", "\rx"):
        assert _csv_safe(bad).startswith("'"), bad
    # Ordinary values are untouched.
    assert _csv_safe("Acme Inc") == "Acme Inc"
    assert _csv_safe("192.0.2.1") == "192.0.2.1"
    assert _csv_safe(None) == ""


def test_write_csv_sanitizes_malicious_org(tmp_path):
    h = Host(subdomain="www.example.com", ips=["192.0.2.1"], http_status=200)
    h.ip_org = {"192.0.2.1": "=cmd|'/c calc'!A1"}
    path = tmp_path / "t.targets.csv"
    report.write_csv([h], str(path))
    rows = list(csv.reader(path.read_text().splitlines()))
    org_cell = rows[1][2]
    assert org_cell.startswith("'=cmd")           # formula defused, value preserved


def test_safe_href_allows_web_schemes_and_blocks_javascript():
    from lrecon.report import _safe_href
    assert _safe_href("https://example.com/x") == "https://example.com/x"
    assert _safe_href("http://example.com") == "http://example.com"
    assert _safe_href("mailto:security@example.com") == "mailto:security@example.com"
    assert _safe_href("/relative/path") == "/relative/path"
    # Hostile schemes collapse to '#'.
    assert _safe_href("javascript:alert(1)") == "#"
    assert _safe_href("JavaScript:alert(1)") == "#"
    assert _safe_href("data:text/html,<script>") == "#"
    assert _safe_href("  javascript:alert(1)") == "#"


def test_scrub_redacts_configured_keys():
    from lrecon.core import _scrub
    keys = {"shodan": "SECRETKEY123", "ipinfo": None, "x": "ab"}  # short/None ignored
    msg = "ConnectError to https://api.shodan.io/api-info?key=SECRETKEY123 failed"
    out = _scrub(msg, keys)
    assert "SECRETKEY123" not in out and "***" in out


def test_name_in_scope_rejects_lookalike_domain():
    # The bug the three former endswith gates could hit.
    from lrecon.sources import name_in_scope
    assert name_in_scope("app.example.com", "example.com") is True
    assert name_in_scope("example.com", "example.com") is True
    assert name_in_scope("testexample.com", "example.com") is False
    assert name_in_scope("notexample.com", "example.com") is False


# --------------------------------------------------------------------------- #
# Features (audit follow-up, PR D)
# --------------------------------------------------------------------------- #
def test_write_sarif_emits_result_per_entry_point(tmp_path):
    res = {"entry_points": [
        {"type": "subdomain-takeover", "target": "x.example.com", "severity": "critical",
         "summary": "Dangling CNAME", "attck": "T1584.001"},
        {"type": "exposed-endpoint", "target": "x.example.com/admin", "severity": "medium",
         "summary": "Live admin route", "attck": "T1190"},
        {"type": "subdomain-takeover", "target": "y.example.com", "severity": "high",
         "summary": "Another dangling", "attck": "T1584.001"},
    ]}
    path = tmp_path / "r.sarif"
    n = report.write_sarif([], res, str(path))
    doc = json.loads(path.read_text())
    assert n == 3 and doc["version"] == "2.1.0"
    run0 = doc["runs"][0]
    assert run0["tool"]["driver"]["name"] == "lrecon"
    # Two distinct rule types (takeover appears twice but is deduped).
    rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
    assert rule_ids == {"subdomain-takeover", "exposed-endpoint"}
    levels = [r["level"] for r in run0["results"]]
    assert levels == ["error", "warning", "error"]        # critical/medium/high
    assert run0["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] \
        == "x.example.com"


def test_write_sarif_empty_when_no_entry_points(tmp_path):
    path = tmp_path / "r.sarif"
    assert report.write_sarif([], {"entry_points": []}, str(path)) == 0
    doc = json.loads(path.read_text())
    assert doc["runs"][0]["results"] == []


def test_dry_run_prints_tiers_and_makes_no_network_call(monkeypatch):
    import lrecon.cli as cli
    lines = []
    monkeypatch.setattr(cli, "log", lambda m: lines.append(m))
    args = argparse.Namespace(
        passive_only=False, vt=True, dork=False, nvd=False, buckets=False,
        no_cf_origin=True, asn_expand=False, brute=False, active_ports=True,
        wayback_paths=False, api_scan=False, verify_emails=True, nuclei=False)
    cli._print_dry_run(args)
    blob = "\n".join(lines)
    assert "DRY RUN" in blob
    assert "AGGRESSIVE" in blob                            # active_ports + verify_emails
    assert "SMTP RCPT-TO email verification" in blob
    assert "TCP port scan" in blob
    # passive-only omits the active HTTP-probe phase.
    lines.clear()
    args.passive_only = True
    cli._print_dry_run(args)
    assert "HTTP probe" not in "\n".join(lines)


def test_ensure_out_dir_creates_nested_path_and_normalizes():
    from lrecon.cli import _ensure_out_dir
    ap = argparse.ArgumentParser()
    with tempfile.TemporaryDirectory() as d:
        # A nested, non-existent output dir is created; the base keeps the name.
        base = _ensure_out_dir(ap, str(Path(d) / "a" / "b" / "recon"))
        assert base == str(Path(d) / "a" / "b" / "recon")
        assert (Path(d) / "a" / "b").is_dir()
        # A trailing separator means "directory" -> default basename appended.
        base2 = _ensure_out_dir(ap, str(Path(d) / "c") + "/")
        assert base2 == str(Path(d) / "c" / "lrecon")
        assert (Path(d) / "c").is_dir()
    # ~ is expanded (no literal tilde survives into the path).
    assert not _ensure_out_dir(ap, "~/x-basename").startswith("~")


def test_ensure_out_dir_errors_when_parent_uncreatable():
    from lrecon.cli import _ensure_out_dir
    ap = argparse.ArgumentParser()
    with tempfile.TemporaryDirectory() as d:
        blocker = Path(d) / "afile"
        blocker.write_text("x")                       # a file where a dir would need to be
        with pytest.raises(SystemExit):               # argparse .error() exits
            _ensure_out_dir(ap, str(blocker / "sub" / "recon"))


# --------------------------------------------------------------------------- #
# Brand-handle enumeration (Sherlock-style, org-scoped)
# --------------------------------------------------------------------------- #
def test_brand_handles_derives_slugs():
    from lrecon.social import brand_handles
    h = brand_handles(["acme-corp.example", "acme-corp.io"], company_name="Acme Corp")
    # domain label as-is, slugified variant, and the company slug; deduped.
    assert "acme-corp" in h and "acmecorp" in h
    assert h == list(dict.fromkeys(h))                # no duplicates
    assert all(x for x in h)                          # no empties


async def test_check_handle_classifies_present_absent_unknown():
    from lrecon.social import check_handle
    sites = {
        "Present": {"url": "https://p.test/{}", "category": "x"},
        "Absent":  {"url": "https://a.test/{}", "category": "x"},
        "Blocked": {"url": "https://b.test/{}", "category": "x"},
        "Msg":     {"url": "https://m.test/{}", "method": "message",
                    "absent_if": "no such user", "category": "x"},
    }

    class _Resp:
        def __init__(self, code, text=""):
            self.status_code = code
            self.text = text
    class _C:
        async def get(self, url, timeout=None, follow_redirects=None, headers=None):
            if url.startswith("https://p.test"):
                return _Resp(200)
            if url.startswith("https://a.test"):
                return _Resp(404)
            if url.startswith("https://b.test"):
                return _Resp(403)                     # bot-blocked -> inconclusive
            return _Resp(200, "sorry, no such user here")   # message method -> absent
    res = {r["site"]: r["status"]
           for r in await check_handle(_C(), "acme", asyncio.Semaphore(4), sites=sites)}
    assert res == {"Present": "present", "Absent": "absent",
                   "Blocked": "unknown", "Msg": "absent"}


def test_summarize_entry_points_flags_squattable_handle_only():
    social = {"acme": [
        {"site": "GitHub", "url": "https://github.com/acme", "status": "absent"},
        {"site": "X/Twitter", "url": "https://x.com/acme", "status": "present"},
        {"site": "TikTok", "url": "https://www.tiktok.com/@acme", "status": "unknown"},
    ]}
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], social=social)
    squat = [e for e in eps if e["type"] == "brand-handle-squat"]
    assert len(squat) == 1
    assert squat[0]["target"] == "GitHub/acme" and squat[0]["attck"] == "T1585.001"


# --------------------------------------------------------------------------- #
# Excavate — in-scope hostname harvesting from responses (BBOT-style)
# --------------------------------------------------------------------------- #
def test_extract_hostnames_from_body_and_headers():
    from lrecon.excavate import extract_hostnames

    class _H:   # mimics httpx.Headers.get
        def __init__(self, d):
            self._d = d
        def get(self, k):
            return self._d.get(k)

    body = """
    <script>fetch("https://api.corp.example/v1/users")</script>
    <img src="//cdn.corp.example/logo.png"> version 1.2.3 app.min.js
    """
    headers = _H({"content-security-policy": "default-src 'self' https://assets.corp.example; "
                                             "connect-src https://auth.corp.example",
                  "location": "https://login.corp.example/"})
    out = extract_hostnames(body, headers)
    assert {"api.corp.example", "cdn.corp.example", "assets.corp.example",
            "auth.corp.example", "login.corp.example"} <= out
    assert "1.2.3" not in out                      # bare version, final label numeric


def test_extract_hostnames_pure_without_headers():
    from lrecon.excavate import extract_hostnames
    assert extract_hostnames("see www.example.org and mail.example.org") == \
        {"www.example.org", "mail.example.org"}
    assert extract_hostnames("", None) == set()


def test_excavate_scope_filter_matches_wire_back_logic():
    # The wire-back keeps only harvested names in scope and not already known
    # (same predicate core.run applies). Guard that contract directly.
    from lrecon.sources import name_in_scope
    harvested = {"api.corp.example", "evil-corp.example", "corp.example.attacker.net", "cdn.corp.example"}
    domains = ["corp.example"]
    known = {"corp.example"}
    new = sorted(n for n in harvested
                 if n not in known and any(name_in_scope(n, d) for d in domains))
    assert new == ["api.corp.example", "cdn.corp.example"]   # lookalikes rejected


# --------------------------------------------------------------------------- #
# badsecrets — known-framework-secret / crypto misconfig detection
# --------------------------------------------------------------------------- #
def _jwt(header: dict, payload=None) -> str:
    def seg(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{seg(header)}.{seg(payload or {'u': 'admin'})}."


def test_badsecrets_viewstate_is_low_pointer_not_rce_claim():
    from lrecon import badsecrets
    body = '<form><input type="hidden" name="__VIEWSTATE" value="/wEPaA==" /></form>'
    fs = [f for f in badsecrets.check_response(body) if f["kind"] == "aspnet-viewstate"]
    # Present → a single low-severity "test offline" pointer. We do NOT claim the
    # MAC is disabled from a passive response (the generator token is not a MAC
    # indicator), so severity is low, not high.
    assert len(fs) == 1 and fs[0]["severity"] == "low"


def test_badsecrets_scans_headers_and_cookies_for_jwt():
    from lrecon import badsecrets

    class _Headers:   # httpx.Headers-like: exposes .items()
        def __init__(self, d):
            self._d = d
        def items(self):
            return self._d.items()

    none_tok = _jwt({"alg": "none", "typ": "JWT"})
    # alg:none JWT carried only in a response header must still be caught.
    hdr = _Headers({"x-access-token": none_tok})
    assert any(f["kind"] == "jwt-alg-none" for f in badsecrets.check_response("", headers=hdr))
    # …and in a cookie.
    assert any(f["kind"] == "jwt-alg-none"
               for f in badsecrets.check_response("", cookies=[f"s={none_tok}"]))


def test_badsecrets_jwt_alg_none_and_symmetric():
    from lrecon import badsecrets
    none_tok = _jwt({"alg": "none", "typ": "JWT"})
    f = badsecrets.check_response("", cookies=[f"session={none_tok}"])
    assert any(x["kind"] == "jwt-alg-none" and x["severity"] == "high" for x in f)
    hs_tok = _jwt({"alg": "HS256"}) + "sig"
    assert any(x["kind"] == "jwt-hs-symmetric" for x in badsecrets.check_response(hs_tok))


def test_badsecrets_no_false_positive_on_ordinary_text():
    from lrecon import badsecrets
    # Ordinary prose that merely contains the word "secret"/"secretary" must not
    # produce a finding (the old unbounded default-secret substring did).
    assert badsecrets.check_response("<p>Contact the secretary about our secret menu.</p>") == []
    assert badsecrets.check_response("<html><body>nothing here</body></html>") == []
    # Two ViewState forms → one finding (deduped by kind).
    dbl = '<input name="__VIEWSTATE"><input name="__VIEWSTATE">'
    assert sum(1 for f in badsecrets.check_response(dbl) if f["kind"] == "aspnet-viewstate") == 1


def test_summarize_entry_points_flags_framework_secret():
    h = Host(subdomain="app.example.com")
    h.framework_secrets = [{"kind": "jwt-alg-none", "severity": "high",
                            "detail": "alg:none JWT"}]
    eps = intel.summarize_entry_points([h], {}, [], {}, [], [])
    fw = [e for e in eps if e["type"] == "framework-secret"]
    assert len(fw) == 1 and fw[0]["severity"] == "high"
    assert fw[0]["target"] == "app.example.com (jwt-alg-none)"


# --------------------------------------------------------------------------- #
# Repo hygiene
# --------------------------------------------------------------------------- #
def test_no_recon_output_is_tracked_in_the_repo():
    """lrecon output is client data — subdomains, IPs, open ports, discovered
    email addresses. Six of these were committed before anyone noticed, because
    .gitignore listed `/lrecon.json` while the tool actually writes
    `lrecon_<timestamp>.json`. Ignore rules don't help once a file is tracked,
    so this test is the thing that actually prevents a recurrence.
    """
    import subprocess
    repo = Path(__file__).resolve().parent.parent
    try:
        tracked = subprocess.run(["git", "ls-files"], cwd=repo, capture_output=True,
                                 text=True, timeout=30).stdout.split()
    except Exception:
        pytest.skip("git not available")
    if not tracked:
        pytest.skip("not a git checkout")
    offenders = [f for f in tracked
                 if re.fullmatch(r"lrecon(_\d{8}_\d{6})?\.[A-Za-z.]+", f)
                 or f.endswith(".origin_ips.txt") or f.endswith(".targets.csv")
                 or f.endswith(".users.csv") or f.endswith(".live.txt")]
    assert offenders == [], f"recon output committed to the repo: {offenders}"


# --------------------------------------------------------------------------- #
# Org-asset enumeration — public GitHub / Docker Hub / Postman (BBOT-style)
# --------------------------------------------------------------------------- #
_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


async def test_github_org_repos_parses_and_scans_readme():
    from lrecon import orgassets

    class _C:
        async def get(self, url, **kwargs):
            if "/orgs/acme/repos" in url:
                return _FakeResp(200, [
                    {"name": "web", "full_name": "acme/web",
                     "html_url": "https://github.com/acme/web",
                     "description": "frontend", "archived": False,
                     "pushed_at": "2026-01-01T00:00:00Z"},
                ])
            if "/repos/acme/web/readme" in url:
                return _FakeRespText(200, f"# web\n\nAWS_KEY={_AWS_KEY}\n")
            return _FakeResp(404, {})

    repos = await orgassets.github_org_repos(_C(), "acme", token=None)
    assert len(repos) == 1 and repos[0]["full_name"] == "acme/web"
    assert any(s["kind"] == "aws-access-key" for s in repos[0]["secrets"])


async def test_github_org_repos_404_is_empty():
    from lrecon import orgassets

    class _C:
        async def get(self, url, **kwargs):
            return _FakeResp(404, {"message": "Not Found"})

    assert await orgassets.github_org_repos(_C(), "nope", token=None) == []


async def test_docker_hub_images_parses_and_skips_private():
    from lrecon import orgassets

    class _C:
        async def get(self, url, **kwargs):
            return _FakeResp(200, {"results": [
                {"name": "api", "description": "public api image",
                 "is_private": False, "pull_count": 10, "last_updated": "x"},
                {"name": "secret-internal", "description": f"token {_AWS_KEY}",
                 "is_private": True},
            ]})

    imgs = await orgassets.docker_hub_images(_C(), "acme")
    assert [i["name"] for i in imgs] == ["api"]   # private one skipped


async def test_postman_search_degrades_on_error():
    from lrecon import orgassets

    class _C:
        async def post(self, url, **kwargs):
            return _FakeResp(500, None)

    assert await orgassets.postman_search(_C(), "acme") == []


async def test_enumerate_org_assets_flattens_secret_hits():
    from lrecon import orgassets

    class _C:
        async def get(self, url, **kwargs):
            if "/orgs/" in url and "/repos" in url:
                # Only the "acme" org exists; slug variants 404.
                if "/orgs/acme/repos" in url:
                    return _FakeResp(200, [
                        {"name": "infra", "full_name": "acme/infra",
                         "html_url": "https://github.com/acme/infra",
                         "description": f"deploy key {_AWS_KEY}", "archived": False}])
                return _FakeResp(404, {})
            if "/repos/acme/infra/readme" in url:
                return _FakeRespText(404, "")
            if "/repositories/" in url:
                return _FakeResp(404, {})
            return _FakeResp(404, {})

        async def post(self, url, **kwargs):
            return _FakeResp(200, {"data": []})

    res = await orgassets.enumerate_org_assets(_C(), ["acme.example"], company_name="Acme")
    assert "acme" in res["org_candidates"]
    assert any(r["full_name"] == "acme/infra" for r in res["github_repos"])
    hits = res["secret_hits"]
    assert hits and hits[0]["source"] == "github" and hits[0]["kind"] == "aws-access-key"


async def test_enumerate_org_assets_no_candidates_is_empty_shape():
    from lrecon import orgassets
    res = await orgassets.enumerate_org_assets(object(), [], company_name=None)
    assert res["github_repos"] == [] and res["docker_images"] == []
    assert res["postman"] == [] and res["secret_hits"] == []


def test_summarize_entry_points_flags_org_asset_secret():
    org_assets = {"secret_hits": [
        {"source": "github", "asset": "acme/infra", "url": "https://github.com/acme/infra",
         "kind": "aws-access-key", "masked": "AKIA…MPLE (20 chars)"}]}
    eps = intel.summarize_entry_points([], {}, [], {}, [], [], org_assets=org_assets)
    leaked = [e for e in eps if e["type"] == "leaked-secret"]
    assert len(leaked) == 1
    assert "github:acme/infra" in leaked[0]["target"] and leaked[0]["attck"] == "T1552.001"


class _PageResp:
    """Response stub carrying json(), headers (for GitHub Link pagination) and
    text, so the paginated org-asset collectors can be exercised."""
    def __init__(self, status_code, data=None, headers=None, text=""):
        self.status_code = status_code
        self._data = data
        self.headers = headers or {}
        self.text = text

    def json(self):
        return self._data


async def test_github_org_repos_follows_link_pagination():
    from lrecon import orgassets
    p1 = [{"name": "a", "full_name": "acme/a", "html_url": "https://github.com/acme/a",
           "description": "", "archived": False}]
    p2 = [{"name": "b", "full_name": "acme/b", "html_url": "https://github.com/acme/b",
           "description": "", "archived": False}]

    class _C:
        async def get(self, url, **kwargs):
            if "readme" in url:
                return _PageResp(404)
            if "page=2" in url:
                return _PageResp(200, p2, headers={})
            return _PageResp(200, p1,
                             headers={"link": '<https://api.github.com/orgs/acme/repos?page=2>; rel="next"'})

    repos = await orgassets.github_org_repos(_C(), "acme", token=None)
    assert {r["full_name"] for r in repos} == {"acme/a", "acme/b"}  # both pages


async def test_docker_hub_images_follows_next_pagination():
    from lrecon import orgassets
    pages = {
        "https://hub.docker.com/v2/repositories/acme/": {
            "results": [{"name": "one", "description": "", "is_private": False}],
            "next": "https://hub.docker.com/v2/repositories/acme/?page=2"},
        "https://hub.docker.com/v2/repositories/acme/?page=2": {
            "results": [{"name": "two", "description": "", "is_private": False}],
            "next": None},
    }

    class _C:
        async def get(self, url, **kwargs):
            return _PageResp(200, pages[url])

    imgs = await orgassets.docker_hub_images(_C(), "acme")
    assert [i["name"] for i in imgs] == ["one", "two"]  # both pages


def test_md_cell_escapes_pipe_and_newline():
    assert report._md_cell("a|b") == "a\\|b"
    assert report._md_cell("line1\nline2") == "line1 line2"
    assert report._md_cell("r\r\nn") == "r  n"
    assert report._md_cell(None) == ""


def test_write_markdown_org_asset_description_cannot_break_table(tmp_path):
    # A repo description with a pipe and newline must not add columns/rows.
    res = {"org_assets": {
        "github_repos": [{"name": "x", "full_name": "acme/x",
                          "url": "https://github.com/acme/x",
                          "description": "evil | col\ninjected row", "archived": False,
                          "secrets": []}],
        "docker_images": [], "postman": [], "secret_hits": []}}
    out = tmp_path / "r.md"
    report.write_markdown([], ["acme.example"], res, str(out))
    body = out.read_text()
    # The asset row is a single table row: exactly 4 cells (5 pipes), no raw
    # newline inside the description, and the literal pipe is escaped.
    row = [ln for ln in body.splitlines() if ln.startswith("| github |")]
    assert len(row) == 1
    # 5 structural delimiters (4 cells); the description's own pipe is escaped
    # (\|) so it does not count as a column break.
    assert row[0].replace("\\|", "").count("|") == 5
    assert "evil \\| col" in row[0] and "injected row" in row[0]


# --------------------------------------------------------------------------- #
# Email-security: subdomain/URL seed normalization to the organizational domain
# --------------------------------------------------------------------------- #
def test_organizational_domain_reduces_subdomains_and_keeps_multilabel_suffix():
    assert intel.organizational_domain("app.staging.trovohealth.example") == "trovohealth.example"
    assert intel.organizational_domain("a.b.example.co.uk") == "example.co.uk"
    assert intel.organizational_domain("example.co.uk") == "example.co.uk"
    assert intel.organizational_domain("trovohealth.example") == "trovohealth.example"   # apex unchanged
    assert intel.organizational_domain("localhost") == "localhost"               # single label
    assert intel.organizational_domain("APP.TARGET.EXAMPLE.") == "target.example"          # case/trailing dot


def test_clean_host_token_strips_url_scheme_path_and_port():
    assert cli.clean_host_token("https://app.target.example:8443/login?q=1") == "app.target.example"
    assert cli.clean_host_token("http://user@host.target.example/") == "host.target.example"
    assert cli.clean_host_token("*.target.example") == "target.example"
    assert cli.clean_host_token("App.Example.COM.") == "app.example.com"
    assert cli.clean_host_token("plain.example.com") == "plain.example.com"


def test_split_targets_cleans_url_domains_but_not_cidrs():
    # A pasted URL becomes a bare host; a CIDR (with its '/') is still parsed
    # as IPs rather than mangled by the host cleaner.
    domains, ips = cli.split_targets(["https://app.target.example/x", "10.0.0.0/30"], 256)
    assert domains == ["app.target.example"]
    assert "10.0.0.1" in ips and "10.0.0.2" in ips


async def test_email_security_subdomain_inherits_org_dmarc_and_spf(monkeypatch):
    answers = {
        ("app.staging.x.test", "TXT"): [],                 # subdomain: no SPF
        ("_dmarc.app.staging.x.test", "TXT"): [],          # subdomain: no DMARC
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 -all")],  # org SPF
        ("_dmarc.x.test", "TXT"): [
            _FakeTXTRecord("v=DMARC1; p=reject; sp=reject; rua=mailto:a@x.test")],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("app.staging.x.test", None)
    assert out["org_domain"] == "x.test" and out["is_subdomain"]
    # DMARC inherited (RFC 7489) with the org's sp applied — no false "No DMARC".
    assert out["dmarc_inherited"] and out["dmarc_domain"] == "x.test"
    assert out["dmarc_parsed"]["sp"] == "reject"
    assert not any("No DMARC record" in i for i in out["issues"])
    # SPF falls back to the org record — no false "No SPF (spoofing risk)".
    assert out["spf_domain"] == "x.test"
    assert not any("No SPF record" in i for i in out["issues"])


async def test_email_security_subdomain_unprotected_when_org_sp_none(monkeypatch):
    answers = {
        ("app.x.test", "TXT"): [_FakeTXTRecord("v=spf1 -all")],  # has own SPF
        ("_dmarc.app.x.test", "TXT"): [],
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 -all")],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord("v=DMARC1; p=reject; sp=none")],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("app.x.test", None)
    assert out["dmarc_inherited"]
    # sp=none means the subdomain is NOT protected by the inherited policy.
    assert any("unprotected" in i and "risk" in i for i in out["issues"])


async def test_email_security_apex_still_flags_missing_spf_and_dmarc(monkeypatch):
    answers = {("x.test", "TXT"): [], ("_dmarc.x.test", "TXT"): []}
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("x.test", None)
    assert not out["is_subdomain"]
    assert any("No SPF record" in i for i in out["issues"])
    assert any("No DMARC record" in i for i in out["issues"])
    assert out["grade"] == "FAIL"   # genuine gaps still graded a failure


async def test_email_security_inherited_dmarc_flags_partial_pct(monkeypatch):
    # An inherited org DMARC with pct<100 only partially enforces — the
    # subdomain must still surface that, not grade PASS.
    answers = {
        ("app.x.test", "TXT"): [_FakeTXTRecord("v=spf1 -all")],
        ("_dmarc.app.x.test", "TXT"): [],
        ("x.test", "TXT"): [_FakeTXTRecord("v=spf1 -all")],
        ("_dmarc.x.test", "TXT"): [_FakeTXTRecord("v=DMARC1; p=reject; pct=50")],
    }
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver(answers))
    out = await intel.email_security("app.x.test", None)
    assert out["dmarc_inherited"]
    assert any("pct=50" in i for i in out["issues"])


def test_split_targets_routes_url_wrapped_ip_to_ips():
    domains, ips = cli.split_targets(["https://203.0.113.9/login"], 256)
    assert ips == ["203.0.113.9"]
    assert domains == []


# --------------------------------------------------------------------------- #
# Deep-subdomain seeds: wildcard exemption + brand-label keyword derivation
# --------------------------------------------------------------------------- #
def test_is_wildcard_phantom_exempts_explicitly_seeded_target():
    from lrecon.sources import is_wildcard_phantom
    wc = {"203.0.113.7"}
    # An explicitly-named target resolving into the platform wildcard pool is a
    # real target, never a phantom.
    seed = Host("pen-test.quantum-staging.caseiq.example", ips=["203.0.113.7"], source={"seed"})
    assert is_wildcard_phantom(seed, wc) is False
    # A passive/brute-discovered name with the same IP IS a phantom.
    passive = Host("rand.caseiq.example", ips=["203.0.113.7"], source={"crtsh"})
    assert is_wildcard_phantom(passive, wc) is True
    # No wildcard pool, or host not fully inside it → not a phantom.
    assert is_wildcard_phantom(passive, set()) is False
    assert is_wildcard_phantom(Host("x.caseiq.example", ips=["198.51.100.1"], source={"crtsh"}), wc) is False


def test_brand_label_from_registrable_domain_for_buckets_and_company():
    # Both the bucket keyword and the company fallback derive from the
    # registrable label, so a deep subdomain yields the org brand, not a subdomain.
    assert intel.organizational_domain("pen-test.quantum-staging.caseiq.example").split(".")[0] == "caseiq"
    assert intel.organizational_domain("caseiq.example").split(".")[0] == "caseiq"
    assert intel.organizational_domain("a.b.example.co.uk").split(".")[0] == "example"


# --------------------------------------------------------------------------- #
# Org-level OSINT keyed on the registrable root for subdomain seeds
# --------------------------------------------------------------------------- #
def test_organizational_domains_dedupes_to_registrable_roots():
    out = intel.organizational_domains(
        ["pen-test.quantum-staging.caseiq.example", "caseiq.example", "a.b.example.co.uk"])
    assert out == ["caseiq.example", "example.co.uk"]    # deduped, order preserved
    assert intel.organizational_domains([]) == []


def test_extract_emails_root_scope_keeps_org_addresses():
    text = ("a@caseiq.example b@mail.caseiq.example c@vendor.example "
            "d@pen-test.quantum-staging.caseiq.example")
    got = people.extract_emails(text, "caseiq.example")    # scope = registrable root
    assert got == {"a@caseiq.example", "b@mail.caseiq.example",
                   "d@pen-test.quantum-staging.caseiq.example"}
    assert "c@vendor.example" not in got                   # out-of-scope dropped
    # Scoping to the bare subdomain (the old behavior) would have lost a@/b@.
    narrow = people.extract_emails(text, "pen-test.quantum-staging.caseiq.example")
    assert narrow == {"d@pen-test.quantum-staging.caseiq.example"}


async def test_scrape_site_emails_scope_widens_to_root(monkeypatch):
    # Host selection stays the seed subtree, but harvested addresses use `scope`.
    host = Host("pen-test.quantum-staging.caseiq.example", ips=["1.2.3.4"],
                http_status=200, scheme="https")

    class _C:
        async def get(self, url, **kw):
            return _FakeRespText(200, "contact security@caseiq.example or app@pen-test.quantum-staging.caseiq.example")
    got = await people.scrape_site_emails(_C(), "pen-test.quantum-staging.caseiq.example",
                                          [host], scope="caseiq.example")
    assert "security@caseiq.example" in got


# --------------------------------------------------------------------------- #
# Email posture dedup: collapse root fallbacks, keep a subdomain's own records
# --------------------------------------------------------------------------- #
def test_email_subject_collapses_root_fallback_but_keeps_own_records():
    es = core._email_subject
    # Apex keys under itself.
    assert es({"domain": "acme.example", "org_domain": "acme.example",
               "is_subdomain": False}) == "acme.example"
    # Subdomain with NOTHING of its own -> inherited root posture -> keys by root
    # (so two such subdomains of one org collapse to one entry).
    fallback = {"domain": "a.acme.example", "org_domain": "acme.example",
                "is_subdomain": True, "spf_domain": "acme.example", "spf": "v=spf1 -all",
                "dmarc": "v=DMARC1; p=reject", "dmarc_inherited": True,
                "dkim": False, "mta_sts": None, "tls_rpt": None}
    assert es(fallback) == "acme.example"
    assert es({**fallback, "domain": "b.acme.example"}) == "acme.example"   # dedups
    # Subdomain with its OWN SPF -> distinct policy -> keeps its own key.
    own_spf = {**fallback, "domain": "mail.acme.example", "spf_domain": "mail.acme.example"}
    assert es(own_spf) == "mail.acme.example"
    # Subdomain with its OWN DMARC (not inherited) -> its own key.
    own_dmarc = {**fallback, "domain": "mail.acme.example", "dmarc_inherited": False}
    assert es(own_dmarc) == "mail.acme.example"
    # Subdomain with its own DKIM / MTA-STS -> its own key.
    assert es({**fallback, "domain": "m.acme.example", "dkim": True}) == "m.acme.example"
    assert es({**fallback, "domain": "m.acme.example", "mta_sts": "v=STSv1; id=x"}) == "m.acme.example"


# --------------------------------------------------------------------------- #
# --exclude: hosts and networks that must never be touched
# --------------------------------------------------------------------------- #
from lrecon import scope
from lrecon.scope import Exclusions, ExcludedTarget


def test_exclusions_match_names_and_addresses():
    e = Exclusions(["mail.target.example", "*.dev.target.example", "203.0.113.0/24",
                    "192.0.2.10-20", "2001:db8::/32", "https://old.target.example/"])
    hit = ["mail.target.example", "x.mail.target.example", "MAIL.target.example.",
           "a.dev.target.example", "old.target.example"]
    miss = ["target.example", "xmail.target.example", "dev.target.example"]
    assert all(e.name(n) for n in hit) and not any(e.name(n) for n in miss)
    assert all(e.ip(i) for i in ("203.0.113.9", "192.0.2.10", "192.0.2.20", "2001:db8::1",
                                 "::ffff:203.0.113.9"))
    assert not any(e.ip(i) for i in ("203.0.114.1", "192.0.2.21", "2001:db9::1"))
    assert not Exclusions() and Exclusions().host(Host("a.example", ips=["1.1.1.1"])) is None


def test_exclusions_reject_anything_not_understood():
    """A typo that is silently ignored means scanning a host without permission."""
    for bad in ("203.0.113.0/33", "203.0.113.300", "mail", "", "*", "https://a.example/admin",
                "a.example/admin", "a.example:8443", "203.0.113.9-5"):
        with pytest.raises(ValueError):
            Exclusions([bad])


def test_load_exclusions_merges_flags_and_file(tmp_path):
    f = tmp_path / "x.txt"
    f.write_text("# do not touch\nmail.target.example  # prod\n\n203.0.113.0/24, 192.0.2.1\n")
    e = scope.load_exclusions(["a.example,b.example", "c.example"], str(f))
    assert e.rules == ["a.example", "b.example", "c.example", "mail.target.example",
                       "203.0.113.0/24", "192.0.2.1"]
    f.write_text("# nothing\n")
    for values, path in (([""], None), (["a.example"], str(f))):     # looks set, excludes nothing
        with pytest.raises(ValueError):
            scope.load_exclusions(values, path)


def test_exclusions_cover_a_host_by_any_address_or_cname():
    e = Exclusions(["203.0.113.0/24", "legacy.vendor.example"])
    assert "203.0.113.5" in e.host(Host("a.example", ips=["198.51.100.1", "203.0.113.5"]))
    assert "CNAME" in e.host(Host("b.example", cname="legacy.vendor.example"))
    assert e.host(Host("c.example", ips=["198.51.100.1"])) is None


def test_split_targets_leaves_out_exclusions_before_the_cap():
    e = Exclusions(["192.0.2.1-3", "mail.target.example"])
    domains, ips = cli.split_targets(
        ["target.example", "mail.target.example", "192.0.2.0/29", "192.0.2.2"], 2, e)
    assert domains == ["target.example"] and ips == ["192.0.2.4", "192.0.2.5"]


def test_split_targets_skips_huge_excluded_ranges_without_walking_them():
    assert cli.split_targets(["::/0"], 4, Exclusions(["::/0"])) == ([], [])
    assert cli.split_targets(["10.0.0.0/8"], 2, Exclusions(["10.0.0.0/9"]))[1] == \
        ["10.128.0.0", "10.128.0.1"]
    assert cli.split_targets(["::ffff:0:0/96"], 4, Exclusions(["0.0.0.0/0"])) == ([], [])


def test_usable_matches_a_plain_walk():
    """The block-skipping walk must agree with testing every address in turn."""
    e = Exclusions(["192.0.2.0/30", "192.0.2.9-14", "192.0.2.12-20", "192.0.2.255", "2001:db8::4/126"])
    for cidr in ("192.0.2.0/24", "192.0.2.0/29", "192.0.2.8/31", "192.0.2.1/32",
                 "2001:db8::/120", "2001:db8::4/127"):
        net = ipaddress.ip_network(cidr)
        every = list(net.hosts())
        got = list(e.usable(net))
        assert [a for a, _n in got if a] == [a for a in every if not e.ip(a)], cidr
        assert sum(n for _a, n in got) == sum(1 for a in every if e.ip(a)), cidr
        assert [a for a, _n in Exclusions().usable(net)] == every, cidr


def _fake_getaddrinfo(table):
    def fake(host, port, *a, **k):
        if host not in table:
            raise socket.gaierror("unknown")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0)) for ip in table[host]]
    return fake


async def test_request_guard_checks_every_redirect_hop(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo({
        "ok.example": ["198.51.100.1"], "alias.example": ["203.0.113.7"]}))
    reached = []

    def handler(request):
        reached.append(request.url.host)
        return httpx.Response(302, headers={"location": "https://alias.example/"})
    e = Exclusions(["203.0.113.0/24"])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler),
                                  event_hooks=e.request_guard(strict=True)) as c:
        with pytest.raises(ExcludedTarget):
            await c.get("https://ok.example/", follow_redirects=True)
        with pytest.raises(ExcludedTarget):                 # can't be shown to be allowed
            await c.get("https://unresolvable.example/")
        # The in-scope host keeps its own answer; only the redirect is refused.
        h = Host("ok.example", ips=["198.51.100.1"])
        await active.http_probe(c, h)
        assert h.http_status == 302 and h.final_url == "https://ok.example"
    assert set(reached) == {"ok.example"}


_NET = {
    "target.example": ["198.51.100.1"], "www.target.example": ["198.51.100.1"],
    "app.target.example": ["198.51.100.2"],
    "mail.target.example": ["198.51.100.3"],        # excluded by name
    "deep.mail.target.example": ["198.51.100.4"],   # ... and so is everything under it
    "vpn.target.example": ["203.0.113.5"],          # excluded by address
    "redir.target.example": ["198.51.100.6"],       # in scope, redirects to an excluded host
    "ns1.target.example": ["203.0.113.53"],         # nameserver on an excluded address
    "ns2.target.example": ["198.51.100.53"],
    "mx.target.example": ["203.0.113.25"],          # MX on an excluded address
}
_OFF_LIMITS = {"mail.target.example", "deep.mail.target.example", "vpn.target.example",
               "ns1.target.example", "mx.target.example", "new.mail.target.example"}


_ACTIVE_FLAGS = ("--active-ports", "--ports", "22", "--api-scan", "--verify-emails")


def _run_cli(monkeypatch, tmp_path, *extra, flags=_ACTIVE_FLAGS):
    """Drive the real CLI end to end on a fake network, recording every contact."""
    from lrecon import cache as _c, core
    seen = {"http": [], "tcp": [], "dns": [], "axfr": []}

    class Resolver:
        async def resolve(self, name, rtype):
            seen["dns"].append(name)
            if rtype == "A" and name in _NET:
                return list(_NET[name])
            if name == "target.example" and rtype == "NS":
                return ["ns1.target.example.", "ns2.target.example."]
            if name == "target.example" and rtype == "MX":
                return [_FakeMXRecord("mx.target.example", 10)]
            if name == "target.example" and rtype == "TXT":
                return [_FakeTXTRecord("v=spf1 ip4:203.0.113.77 -all")]
            raise Exception("no answer")

        async def resolve_address(self, ip):
            raise Exception("no answer")
    for mod in (sources, intel, people):
        monkeypatch.setattr(mod, "get_resolver", lambda ns: Resolver())

    async def resolve_full(name, ns):
        seen["dns"].append(name)
        return list(_NET.get(name, [])), None, name not in _NET
    for mod in (core, intel):
        monkeypatch.setattr(mod, "resolve_full", resolve_full)
    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo(_NET))

    async def passive(client, domains, keys, no_pd=False):
        return ({n: {"ct"} for n in _NET if not n.startswith(("ns", "mx"))}, {"ct": 7}, {})
    monkeypatch.setattr(core, "passive_enum", passive)

    def handler(request):
        host = request.url.host
        seen["http"].append(host)
        if host == "redir.target.example":
            return httpx.Response(302, headers={"location": "https://vpn.target.example/"})
        if request.url.path == "/.well-known/openid-configuration":
            if host in ("app.target.example", "vpn.target.example"):
                return httpx.Response(200, json={"issuer": "https://acme.okta.com"})
            return httpx.Response(404)
        if request.url.path == "/.well-known/security.txt" and host == "target.example":
            return httpx.Response(200, text="Contact: mailto:security@target.example\n")
        if host in _NET:
            return httpx.Response(200, text='<a href="https://new.mail.target.example/">x</a>')
        return httpx.Response(404)
    real = httpx.AsyncClient
    monkeypatch.setattr(core.httpx, "AsyncClient",
                        lambda **k: real(transport=httpx.MockTransport(handler), **k))

    async def open_connection(host, port, **k):
        seen["tcp"].append(host)
        raise OSError("refused")
    monkeypatch.setattr(asyncio, "open_connection", open_connection)

    async def xfr(ip, *a, **k):
        seen["axfr"].append(ip)
        raise OSError("refused")
    monkeypatch.setattr(intel.dns.asyncquery, "inbound_xfr", xfr)

    async def no_people(*a, **k):
        return [Person(email="a@target.example", source={"t"})]
    monkeypatch.setattr(core, "enumerate_people", no_people)
    monkeypatch.setattr(core, "verify_keys", lambda *a, **k: asyncio.sleep(0))
    monkeypatch.setattr(cli, "load_keys", lambda a: collections.defaultdict(
        lambda: None, hunter="k"))
    monkeypatch.setattr(state, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(_c, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(enrich.RateLimiter, "wait", lambda self: asyncio.sleep(0))
    out = tmp_path / "out"
    try:
        cli._recon(["target.example", "203.0.113.4/31", "--no-pd", "--no-progress", *flags,
                    "-o", str(out / "r"), *extra])
    finally:
        _c.configure(enabled=False)
    files = {p.suffixes[-1] if len(p.suffixes) < 2 else "".join(p.suffixes): p.read_text()
             for p in out.iterdir() if p.is_file()}
    return seen, files


def test_excluded_hosts_are_never_contacted_end_to_end(monkeypatch, tmp_path):
    seen, files = _run_cli(monkeypatch, tmp_path,
                           "--exclude", "mail.target.example", "--exclude", "203.0.113.0/24")
    assert not _OFF_LIMITS & set(seen["http"])
    assert not _OFF_LIMITS & set(seen["tcp"])
    assert not [t for t in seen["tcp"] + seen["axfr"] if t.startswith("203.0.113.")]
    # A name excluded by name isn't even looked up.
    assert not [n for n in seen["dns"] if n.endswith("mail.target.example")]
    # Everything else was still tested, including the host behind a refused redirect.
    assert {"target.example", "app.target.example", "redir.target.example"} <= set(seen["http"])
    assert "198.51.100.2" in seen["tcp"] and seen["axfr"] == ["198.51.100.53"]

    doc = json.loads(files[".json"])
    names = {h["subdomain"]: h for h in doc["hosts"]}
    assert not _OFF_LIMITS & set(names)
    assert names["redir.target.example"]["http_status"] == 302
    assert doc["excluded"]["rules"] == ["mail.target.example", "203.0.113.0/24"]
    assert {"mail.target.example", "deep.mail.target.example", "vpn.target.example"} \
        <= set(doc["excluded"]["hosts"])
    # Nothing off limits leaks into the files handed on to other tools.
    for suffix, text in files.items():
        if suffix in (".live.txt", ".targets.csv", ".handoff.sh", ".origin_ips.txt"):
            assert not [n for n in _OFF_LIMITS if n in text] and "203.0.113." not in text, suffix
    assert "Excluded from testing" in files[".md"] and "Excluded from testing" in files[".html"]


def test_same_run_without_exclusions_does_contact_them(monkeypatch, tmp_path):
    """Control for the test above: the fake network really does expose these."""
    seen, files = _run_cli(monkeypatch, tmp_path)
    assert {"mail.target.example", "vpn.target.example"} <= set(seen["http"])
    assert "203.0.113.5" in seen["tcp"] and "mx.target.example" in seen["tcp"]
    assert "203.0.113.53" in seen["axfr"] and "new.mail.target.example" in seen["dns"]
    assert "Excluded from testing" not in files[".md"] + files[".html"]


def test_run_reports_oidc_and_security_txt(monkeypatch, tmp_path):
    """Both ran after the HTTP client was closed, and the error was swallowed, so
    no real run ever reported either. The unit tests couldn't see it: they pass
    in their own client."""
    _seen, files = _run_cli(monkeypatch, tmp_path, "--exclude", "203.0.113.0/24")
    doc = json.loads(files[".json"])
    assert [(a["host"], a["idp"]) for a in doc["auth_surface"]] == [("app.target.example", "Okta")]
    assert [t["host"] for t in doc["security_txt"]] == ["target.example"]
    assert "security@target.example" in files[".md"] and "security@target.example" in files[".html"]


def test_passive_only_never_fetches_discovery_documents(monkeypatch, tmp_path):
    for fn in ("auth_surface", "security_txt"):
        monkeypatch.setattr(core, fn, lambda *a: pytest.fail("target contacted"))
    seen, _files = _run_cli(monkeypatch, tmp_path, flags=("--passive-only",))
    assert not set(_NET) & set(seen["http"]) and not set(_NET) & set(seen["tcp"])


def test_cli_stops_on_a_bad_exclusion_or_when_nothing_is_left(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(cli, "run", lambda *a: pytest.fail("scan must not start"))
    for argv, msg in ((["target.example", "--exclude", "10.0.0.0/33"], "not a valid IP or CIDR"),
                      (["target.example", "--exclude", "target.example"], "every target is excluded")):
        with pytest.raises(SystemExit):
            cli._recon(argv + ["-o", str(tmp_path / "r")])
        assert msg in capsys.readouterr().err


async def test_cf_origin_and_vt_history_drop_excluded_addresses(monkeypatch):
    from lrecon import vt as _vt
    e = Exclusions(["45.79.10.0/24"])
    nets = [ipaddress.ip_network(c) for c in CF_FALLBACK]
    hosts = {"target.example": Host("target.example", ips=["104.16.5.5"]),
             "dev.target.example": Host("dev.target.example", ips=["45.79.10.20"])}
    monkeypatch.setattr(intel, "get_resolver", lambda ns: _FakeDNSResolver({}))
    res = await intel.cloudflare_origin_analysis(
        _NoHTTP(), _NoHTTP(), ["target.example"], hosts, {}, nets, active=True,
        resolver_ns=None, exclude=e)
    assert res["detected"] and res["candidates"] == {}

    hist = {"target.example": {"ip_history": [{"ip": "45.79.10.20"}]}}

    async def owner(*a):
        return {"org": "AS1 X"}
    monkeypatch.setattr(_vt, "enrich_ipinfo", owner)
    await _vt.enrich_ip_history(None, hist, None, nets, {"target.example": {"104.16.5.5"}}, exclude=e)
    assert hist["target.example"]["ip_history"][0]["origin_candidate"] is False


async def test_nuclei_does_not_follow_redirects_with_exclusions(monkeypatch):
    cmds = []

    async def fake_run(cmd, stdin, timeout=0):
        cmds.append(cmd)
        return ""
    monkeypatch.setattr(backends, "have", lambda t: True)
    monkeypatch.setattr(backends, "_run_nuclei", fake_run)
    await backends.nuclei_scan(["https://a.example"])
    await backends.nuclei_scan(["https://a.example"], follow_redirects=False)
    assert "-disable-redirects" not in cmds[0] and "-disable-redirects" in cmds[1]
