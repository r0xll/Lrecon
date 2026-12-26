from __future__ import annotations
import asyncio, base64, ipaddress, json
import httpx
from .common import *
from .cache import cached
from . import cache as _cache

# --------------------------------------------------------------------------- #
# Phase 3 — enrichment per UNIQUE IP
# --------------------------------------------------------------------------- #
async def enrich_ipinfo(client, ip, token) -> dict:
    """ASN / org / reverse-DNS / geo. Reliable regardless of scan coverage."""
    async def _fetch():
        url = f"https://ipinfo.io/{ip}/json" + (f"?token={token}" if token else "")
        try:
            r = await client.get(url, timeout=15)
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        return {}
    return await cached("ipinfo", ip, _fetch)


def use_shodan_ports(has_key, n_ips: int, max_ips: int) -> bool:
    """Whether the ports/CVE layer should use the per-IP Shodan host API (a hard
    1 req/s) rather than InternetDB (Shodan's free, unthrottled dataset). Shodan
    only when a key is set and either the cap is disabled (0) or the set fits
    under it — above the cap, InternetDB's near-equivalent data is worth the huge
    speedup."""
    return bool(has_key) and (max_ips == 0 or n_ips <= max_ips)


_IPINFO_BATCH = 1000    # ipinfo's /batch accepts up to 1000 items per POST


async def enrich_ipinfo_batch(client, ips, token) -> dict:
    """`{ip: data}` for every IP, using ipinfo's token-only /batch endpoint so a
    thousand IPs cost ~one request instead of a thousand. Serves per-IP from the
    disk cache first (same namespace/TTL as enrich_ipinfo) and only batches the
    misses. A chunk that errors or is rejected (a free token that disallows
    batch) falls back to per-IP enrich_ipinfo, so data and behaviour are
    unchanged — only slower. Requires a token; the keyless path has no batch and
    should keep calling enrich_ipinfo per IP."""
    uniq = list(dict.fromkeys(ips))
    out, missing = {}, []
    for ip in uniq:
        v = _cache.get("ipinfo", ip)
        if v is not None:
            out[ip] = v
        else:
            missing.append(ip)

    async def _fallback(chunk):
        for ip in chunk:
            out[ip] = await enrich_ipinfo(client, ip, token)

    for i in range(0, len(missing), _IPINFO_BATCH):
        chunk = missing[i:i + _IPINFO_BATCH]
        try:
            r = await client.post(f"https://ipinfo.io/batch?token={token}",
                                  json=chunk, timeout=30)
            if r.status_code != 200:
                await _fallback(chunk)
                continue
            data = r.json() or {}
        except Exception:
            await _fallback(chunk)
            continue
        for ip in chunk:
            row = data.get(ip)
            if isinstance(row, dict):
                out[ip] = row
                _cache.put("ipinfo", ip, row)
            else:
                out[ip] = {}
    return out


async def enrich_shodan_host(client, ip, key, limiter) -> dict:
    async def _fetch():
        for attempt in range(3):
            await limiter.wait()
            try:
                r = await client.get(f"https://api.shodan.io/shodan/host/{ip}?key={key}", timeout=20)
                if r.status_code == 200:
                    return r.json()
                if r.status_code == 429:
                    await asyncio.sleep(2 * (attempt + 1))
                    continue
                return {}
            except Exception:
                return {}
        return {}
    return await cached("shodan", ip, _fetch)


async def enrich_internetdb(client, ip) -> dict:
    async def _fetch():
        try:
            r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=15)
            if r.status_code == 200:
                return r.json()
        except Exception:
            pass
        return {}
    return await cached("internetdb", ip, _fetch)


async def asn_cymru(ip, resolver_ns) -> dict:
    """Keyless IP -> ASN / AS-name / prefix via Team Cymru's DNS zone — no HTTP,
    no rate limit, authoritative. `{asn:"AS###", org, prefix, country}` or {}.

    IPv4 queries `<reversed octets>.origin.asn.cymru.com`, IPv6 the nibble form
    under origin6; the TXT answer is `ASN | prefix | country | registry | date`
    (ASN unprefixed, sometimes several). A second TXT at `AS<n>.asn.cymru.com`
    gives the AS name (its last `|` field)."""
    from .sources import get_resolver, _HAVE_DNS
    if not _HAVE_DNS:
        return {}
    try:
        ipa = ipaddress.ip_address(ip)
    except ValueError:
        return {}
    if ipa.version == 4:
        rev = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    else:
        nibbles = ipa.exploded.replace(":", "")
        rev = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"

    async def _fetch():
        res = get_resolver(resolver_ns)

        def _txt(ans):
            return "".join(s.decode(errors="ignore") for s in ans[0].strings)

        try:
            fields = [f.strip() for f in _txt(await res.resolve(rev, "TXT")).split("|")]
        except Exception:
            return {}
        if not fields or not fields[0]:
            return {}
        asn_num = fields[0].split()[0]                      # first ASN if several
        out = {"asn": f"AS{asn_num}",
               "prefix": fields[1] if len(fields) > 1 else None,
               "country": fields[2] if len(fields) > 2 else None, "org": None}
        try:
            nfields = [f.strip() for f in
                       _txt(await res.resolve(f"AS{asn_num}.asn.cymru.com", "TXT")).split("|")]
            if nfields and nfields[-1]:
                out["org"] = nfields[-1]                     # e.g. "GOOGLE, US"
        except Exception:
            pass
        return out
    return await cached("cymru", ip, _fetch)


def synth_asn_org(cy: dict, rd: dict | None) -> str | None:
    """Combine keyless Cymru + RDAP results into the `AS#### Name` string that
    `apply_ipinfo` parses, or None if neither gives anything.

    Prefers a real org name (Cymru's AS-name, else RDAP's) over a bare ASN, so a
    missing Cymru name doesn't lock in `AS####` as the org and shut RDAP out —
    the ASN is kept and the name filled from whichever source has it."""
    cy, rd = cy or {}, rd or {}
    name = cy.get("org") or rd.get("org")
    if cy.get("asn"):
        return f"{cy['asn']} {name or ''}".strip()
    return rd.get("org") or None


async def rdap_ip(client, ip) -> dict:
    """Keyless IP RDAP (via the rdap.org bootstrap redirector to the authoritative
    RIR): `{net_name, org, abuse, start, end}` of whatever is present, else {}.
    Standards-based; adds an abuse contact IPinfo/Cymru don't carry."""
    async def _fetch():
        try:
            r = await client.get(f"https://rdap.org/ip/{ip}", timeout=20,
                                 follow_redirects=True)
            if r.status_code != 200:
                return {}
            data = r.json()
        except Exception:
            return {}

        def _vcard(entity, field):
            arr = entity.get("vcardArray")
            if not isinstance(arr, list) or len(arr) < 2:
                return None
            for item in arr[1]:
                if isinstance(item, list) and item and item[0] == field and len(item) > 3:
                    return item[3]
            return None

        # start/end let abuse_contacts() reuse one answer for the whole netblock.
        out = {"net_name": data.get("name"), "org": None, "abuse": None,
               "start": data.get("startAddress"), "end": data.get("endAddress")}

        def _walk(entities):
            for e in entities or []:
                if not isinstance(e, dict):
                    continue
                roles = e.get("roles") or []
                if out["org"] is None and any(r in roles for r in
                                              ("registrant", "owner", "administrative")):
                    out["org"] = _vcard(e, "fn")
                if out["abuse"] is None and "abuse" in roles:
                    out["abuse"] = _vcard(e, "email")
                _walk(e.get("entities"))
        _walk(data.get("entities"))
        out["org"] = out["org"] or out["net_name"]
        return {k: v for k, v in out.items() if v}
    return await cached("rdap_ip", ip, _fetch)


async def fill_ip_owner(client, ip, info: dict | None, resolver_ns) -> dict:
    """`info` (an IPinfo payload) with a missing ASN/org filled in keylessly.

    The one place the IPinfo -> Team Cymru -> RDAP order lives, so in-scope
    hosts, Cloudflare origin candidates, MX hosts and VirusTotal's historical
    IPs all get the same answer. Costs nothing when IPinfo already named an
    owner; RDAP is only asked when Cymru has no name either."""
    info = dict(info or {})
    if info.get("org"):
        return info
    # Paid IPinfo plans can put the owner in a nested object instead. Rewrite it
    # as the "AS#### Name" string, the only form apply_ipinfo and others read.
    asn_obj = info.get("asn")
    if isinstance(asn_obj, dict) and asn_obj.get("asn") and asn_obj.get("name"):
        info["org"] = f"{asn_obj['asn']} {asn_obj['name']}"
        return info
    try:
        if not ipaddress.ip_address(ip).is_global:
            return info                     # private/reserved: no public owner to find
    except ValueError:
        return info
    cy = await asn_cymru(ip, resolver_ns)
    rd = {} if cy.get("org") else await rdap_ip(client, ip)
    org = synth_asn_org(cy, rd)
    if org:
        info["org"] = org
    if cy.get("country") and not info.get("country"):
        info["country"] = cy["country"]
    return info


_ABUSE_MAX_FAILURES = 5     # consecutive failures before RDAP is treated as down


async def abuse_contacts(client, ips, limiter, cap: int = 100) -> tuple:
    """RDAP abuse contacts for `ips`: `({ip: email}, stats)`.

    One lookup per *netblock*, not per IP: each answer carries the range it
    covers, and later IPs inside it reuse the answer (a customer reassignment
    inside a provider's block may therefore show the provider's contact, which
    is still a valid place to report to). Sequential on purpose —
    concurrent lookups would all miss before the first range came back, and
    rdap.org is a shared free service. `stats` is `{lookups, failed, skipped}`,
    where skipped IPs were never asked about (over `cap`, or RDAP stopped
    answering) and so are unknown, not contactless."""
    out, stats = {}, {"lookups": 0, "failed": 0, "skipped": 0}
    addrs = []
    for ip in dict.fromkeys(ips):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_global:
            addrs.append(a)
    addrs.sort(key=lambda a: (a.version, int(a)))
    blocks, streak = [], 0                                  # [(first, last, email)]
    for a in addrs:
        hit = next((b for b in blocks if b[0].version == a.version
                    and b[0] <= a <= b[1]), None)
        if hit is None:
            if stats["lookups"] >= cap or streak >= _ABUSE_MAX_FAILURES:
                stats["skipped"] += 1
                continue
            stats["lookups"] += 1
            await limiter.wait()
            rd = await rdap_ip(client, str(a))
            if not rd:
                stats["failed"] += 1
                streak += 1
                continue
            streak = 0
            try:
                first, last = (ipaddress.ip_address(rd["start"]),
                               ipaddress.ip_address(rd["end"]))
            except (KeyError, ValueError):
                first = last = a
            if first.version != a.version or not first <= a <= last:
                first = last = a
            hit = (first, last, rd.get("abuse"))
            blocks.append(hit)
        if hit[2]:
            out[str(a)] = hit[2]
    return out, stats


def apply_ipinfo(h: Host, data: dict, ip: str | None = None) -> None:
    if not data:
        return
    h.enrich_src.add("ipinfo")
    h.source.add("ipinfo")
    org = data.get("org")                           # e.g. "AS15169 Google LLC"
    if org:
        parts = org.split(" ", 1)
        if parts[0].startswith("AS"):
            org_name = parts[1] if len(parts) > 1 else org
            # Set the scalar asn+org together (first IP with an ASN wins) so the
            # fallback pair always comes from the same IP/source — never an
            # ipinfo ASN glued to another IP's (or Shodan's) org. The honest
            # per-IP breakdown lives in ip_asn/ip_org below.
            if not h.asn:
                h.asn = parts[0]
                h.org = h.org or org_name
            if ip:
                h.ip_asn[ip] = parts[0]
                h.ip_org[ip] = org_name
        else:
            h.org = h.org or org
            if ip:
                h.ip_org[ip] = org
    h.rdns = h.rdns or data.get("hostname")
    h.country = h.country or data.get("country")
    if ip and data.get("country"):
        h.ip_country[ip] = data["country"]


def apply_ports(h: Host, data: dict, src: str) -> None:
    if not data:
        return
    h.enrich_src.add(src)
    h.source.add(src)
    h.ports = sorted(set(h.ports) | set(data.get("ports", [])))
    h.vulns = sorted(set(h.vulns) | set(data.get("vulns", []) or []))
    if src == "shodan":
        h.isp = h.isp or data.get("isp")
        h.org = h.org or data.get("org")
    else:
        h.cpes = sorted(set(h.cpes) | set(data.get("cpes", [])))



# --------------------------------------------------------------------------- #
# Tech-stack confirmation — cross-references Shodan/InternetDB-reported CPEs
# (the basis for h.vulns/h.cpes-derived CVE hits) against the live tech-detect
# probe (h.tech, Wappalyzer via the ProjectDiscovery httpx backend's -td flag).
# Shodan/InternetDB data comes from a periodic internet-wide scan that can be
# weeks old; this flags whether the reported vulnerable software still looks
# live, cutting down manual CVE triage instead of chasing every stale banner.
# --------------------------------------------------------------------------- #
def _cpe_vendor_product(cpe: str) -> tuple:
    """(vendor, product) from a CPE 2.2 or 2.3 string, lowercased with
    underscores turned to spaces for loose matching against Wappalyzer-style
    tech names — e.g. cpe:2.3:a:apache:http_server:2.4.49:... ->
    ("apache", "http server")."""
    body = cpe[5:] if cpe.startswith("cpe:/") else cpe.removeprefix("cpe:2.3:")
    parts = body.split(":")

    def norm(x):
        return x.replace("_", " ").lower() if x and x not in ("*", "-") else None

    vendor = norm(parts[1]) if len(parts) > 1 else None
    product = norm(parts[2]) if len(parts) > 2 else None
    return vendor, product


def tech_stack_confirms_cpe(tech: list, cpe: str) -> bool:
    """True if any live-detected tech entry (e.g. "WordPress:6.4.2") names
    the same vendor/product as the CPE — i.e. what's actually being served
    right now still looks like the software the CVE data is about."""
    vendor, product = _cpe_vendor_product(cpe)
    needles = [n for n in (vendor, product) if n]
    if not needles:
        return False
    for entry in tech or []:
        name = entry.split(":", 1)[0].replace("_", " ").lower()
        if any(needle in name or name in needle for needle in needles):
            return True
    return False


def confirm_tech_stack(h: Host) -> bool | None:
    """
    True  — at least one Shodan/InternetDB-reported CPE matches something
            live-detected — the CVE-relevant software still looks present.
    False — CPEs were reported but none matched what's live right now — the
            banner may be stale, already patched, or the service replaced;
            worth a second look before spending validation time on it.
    None  — nothing to compare (no live tech-detect data, or no CPEs
            reported for this host).
    """
    if not h.tech or not h.cpes:
        return None
    return any(tech_stack_confirms_cpe(h.tech, cpe) for cpe in h.cpes)



# --------------------------------------------------------------------------- #
# Favicon hashing (Shodan-compatible mmh3) + pivot
# --------------------------------------------------------------------------- #
def _favicon_mmh3(content: bytes) -> int:
    import base64
    try:
        import mmh3
    except Exception:
        return None
    return mmh3.hash(base64.encodebytes(content))


async def favicon_hash(client, base_url: str):
    try:
        r = await client.get(base_url.rstrip("/") + "/favicon.ico", timeout=10,
                            follow_redirects=True)
        if r.status_code == 200 and r.content:
            return _favicon_mmh3(r.content)
    except Exception:
        pass
    return None


# Favicons are tiny; a big body at /favicon.ico is a mislabelled page or an
# error doc, not an icon. Cap so a self-contained HTML report can't be bloated
# by a stray multi-MB response embedded as a data URI.
FAVICON_MAX_BYTES = 64 * 1024


def seed_favicon_sources(hosts, domains) -> dict:
    """`{favicon_hash: [seed host(s) serving it]}`, restricted to the seed
    domains and their `www`.

    Deliberately NOT every enumerated host: a subdomain running GitLab, cPanel
    or Google Workspace serves that vendor's stock favicon, and pivoting on it
    floods the results with unrelated hosts running the same software. A favicon
    is a company fingerprint only when it's the company's — served by a domain
    the operator actually named. `www.<seed>` is included because it's the same
    canonical site, not a vendor subdomain.
    """
    import collections
    seed_hosts = set(domains) | {f"www.{d}" for d in domains}
    out = collections.defaultdict(list)
    for h in hosts:
        if getattr(h, "favicon_hash", None) and h.subdomain in seed_hosts:
            out[h.favicon_hash].append(h.subdomain)
    return {fh: sorted(srcs) for fh, srcs in out.items()}


def favicon_fetch_base(host) -> str:
    """Origin to fetch a seed host's favicon from, on the scheme it actually
    answered on (`http` or `https`), falling back to https when unknown.

    Hardcoding https makes an http-only host burn the full favicon timeout and
    render no icon, stalling a multi-domain scan — the recorded scheme avoids
    that. Kept pure so the scheme choice is unit-testable without the pipeline.
    """
    scheme = getattr(host, "scheme", None) or "https"
    return f"{scheme}://{host.subdomain}"


async def favicon_data_uri(client, base_url: str) -> str | None:
    """The favicon a host serves, as a `data:` URI for inline display — so a
    report reader can see the icon a pivot hash actually corresponds to and
    confirm it's the org's logo rather than a framework default.

    Reuses the same `/favicon.ico` fetch as favicon_hash(); returns None on
    non-200, an empty/oversized body, or any error. The MIME type comes from the
    response so an SVG or PNG favicon renders correctly, defaulting to
    `image/x-icon` for the classic `.ico`.
    """
    import base64
    try:
        r = await client.get(base_url.rstrip("/") + "/favicon.ico", timeout=10,
                            follow_redirects=True)
        if r.status_code != 200 or not r.content or len(r.content) > FAVICON_MAX_BYTES:
            return None
        mime = (r.headers.get("content-type") or "image/x-icon").split(";")[0].strip()
        if not mime.startswith("image/"):
            mime = "image/x-icon"
        b64 = base64.b64encode(r.content).decode("ascii")
        return f"data:{mime};base64,{b64}"
    except Exception:
        return None


# A favicon shared by more hosts than this is a framework/CDN default (stock
# nginx, WordPress, a JS framework), not a company marker — pivoting on it drags
# in tens of thousands of unrelated hosts. Shodan returns the total up front, so
# we can decide to skip before paging a single result.
FAVICON_MAX_MATCHES = 500


def classify_favicon_matches(matches: list, domains, name_in_scope) -> tuple:
    """Tag each match with a scope and pick the expansion candidates.

    Scope is `in-scope` (a hostname is under a seed domain), `cross-domain` (has
    hostnames, none in scope), or `ip-only` (no hostname to reason about).
    Returns `(tagged_matches, {hostname: ip})` — the second is the cross-domain
    hosts, and *only* those: an in-scope name is already enumerated, and a bare
    IP is nothing to probe by hostname.

    Kept as a pure function precisely because it is the ROE-relevant decision —
    which hosts become probe candidates — so it can be tested without standing
    up the whole pipeline. `name_in_scope` is injected to avoid an import cycle.
    """
    expand = {}
    for m in matches:
        names = m.get("hostnames") or []
        if any(name_in_scope(n, d) for n in names for d in domains):
            m["scope"] = "in-scope"
        elif names:
            m["scope"] = "cross-domain"
            for n in names:
                expand.setdefault(n, m["ip"])
        else:
            m["scope"] = "ip-only"
    return matches, expand


async def shodan_favicon_pivot(client, fhash: int, key: str, cf_nets,
                               limiter=None) -> dict:
    """Hosts across the internet serving a given favicon — the point being to
    find a company's assets whose names don't resemble the seed domains.

    Returns one of:
      * ``{"skipped": total}`` — too common to be a marker (see FAVICON_MAX_MATCHES).
      * ``{"matches": [...]}``  — each a dict of the evidence needed to judge
        ownership: ip, hostnames, org, cert CN, title, port, and whether it sits
        behind Cloudflare. The old version returned bare IPs and dropped all of
        this, which is exactly what a favicon pivot exists to surface.
      * ``{}`` — no key, error, or genuinely nothing.

    Cloudflare hosts are flagged rather than dropped: an origin answering on a
    shared favicon behind CF is worth *seeing*, same reasoning as the VT
    hosting-history origin candidates.
    """
    if not key:
        return {}
    if limiter is not None:
        await limiter.wait()
    try:
        r = await client.get("https://api.shodan.io/shodan/host/search",
                            params={"key": key, "query": f"http.favicon.hash:{fhash}"},
                            timeout=25)
        if r.status_code != 200:
            return {}
        data = r.json()
        total = data.get("total") or 0
        if total > FAVICON_MAX_MATCHES:
            return {"skipped": total}
        out = []
        for m in data.get("matches", []):
            ip = m.get("ip_str")
            if not ip:
                continue
            ssl = m.get("ssl") or {}
            cert_cn = (((ssl.get("cert") or {}).get("subject") or {}).get("CN"))
            out.append({
                "ip": ip,
                "port": m.get("port"),
                "hostnames": sorted(m.get("hostnames") or []),
                "org": m.get("org"),
                "cert_cn": cert_cn,
                "title": (m.get("http") or {}).get("title") or m.get("title"),
                "in_cf": in_cf(ip, cf_nets),
            })
        return {"matches": out}
    except Exception:
        return {}



# --------------------------------------------------------------------------- #
# NVD CVE enrichment (CPE -> CVE, keyless, cached)
# --------------------------------------------------------------------------- #
def _cpe23(cpe: str) -> str:
    """Best-effort CPE 2.2 -> 2.3 for NVD virtualMatchString."""
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if cpe.startswith("cpe:/"):
        body = cpe[5:]
        parts = body.split(":")
        parts += ["*"] * (11 - len(parts))
        return "cpe:2.3:" + ":".join(parts)
    return cpe


def _is_dos_only(vector: str | None) -> bool:
    """
    True if the CVSS vector's only impact is Availability — a classic DoS with no
    confidentiality/integrity impact. Not useful as an initial-access lead for a
    red team, so callers use this to drop it from entry-point consideration.
    Works for both v2 ("...C:N/I:N/A:C") and v3.x ("...C:N/I:N/A:H") vectors,
    since both use N for "None" on the C/I/A metrics.
    """
    if not vector:
        return False
    parts = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    return parts.get("A", "N") != "N" and parts.get("C", "N") == "N" and parts.get("I", "N") == "N"


def _parse_nvd_vuln(v: dict) -> dict:
    """Shared parser for one NVD `vulnerabilities[]` entry -> id/cvss/vector/desc/dos_only."""
    cve = v.get("cve", {})
    cid = cve.get("id")
    score = vector = None
    metrics = cve.get("metrics", {})
    for mk in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(mk):
            data = metrics[mk][0]["cvssData"]
            score = data.get("baseScore")
            vector = data.get("vectorString")
            break
    desc = next((d.get("value") for d in cve.get("descriptions", [])
                if d.get("lang") == "en"), None)
    if desc and len(desc) > 160:
        desc = desc[:160].rstrip() + "…"
    return {"id": cid, "cvss": score, "vector": vector, "desc": desc,
            "dos_only": _is_dos_only(vector)}


async def nvd_lookup(client, cpe: str, cache: dict, limiter) -> list:
    key = _cpe23(cpe)
    if key in cache:                        # per-run in-memory dedup
        return cache[key]

    async def _fetch():
        await limiter.wait()
        out = []
        try:
            r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                params={"virtualMatchString": key, "resultsPerPage": 20},
                                timeout=30)
            if r.status_code == 200:
                for v in r.json().get("vulnerabilities", []):
                    parsed = _parse_nvd_vuln(v)
                    if parsed["id"]:
                        out.append(parsed)
        except Exception:
            pass
        return out
    out = await cached("nvd", key, _fetch)   # cross-run disk cache (dominant win)
    cache[key] = out
    return out


async def nvd_lookup_by_id(client, cve_id: str, cache: dict, limiter) -> dict | None:
    """
    Direct CVE-ID lookup — enriches bare IDs (e.g. Shodan/InternetDB `vulns` hits,
    which carry no CVSS/description on their own) with the same id/cvss/vector/desc/
    dos_only shape as nvd_lookup(), so they can be severity-ranked and DoS-filtered too.
    """
    if cve_id in cache:
        return cache[cve_id]

    async def _fetch():
        await limiter.wait()
        try:
            r = await client.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                params={"cveId": cve_id}, timeout=30)
            if r.status_code == 200:
                vulns = r.json().get("vulnerabilities", [])
                if vulns:
                    return _parse_nvd_vuln(vulns[0])
        except Exception:
            pass
        return None
    out = await cached("nvd_id", cve_id, _fetch)
    cache[cve_id] = out
    return out


async def poc_lookup(client, cve_id: str, cache: dict, limiter) -> list | None:
    """
    Public PoC availability via nomi-sec/PoC-in-GitHub — a keyless aggregator
    that maintains one JSON file per CVE (<year>/<CVE-ID>.json) listing GitHub
    repos referencing it, with star counts. A 404 is the only authoritative
    "no known public PoC" signal — retry everything else (403/429/5xx,
    network errors) rather than treating it as absence, and don't cache a
    failure as []: doing so would permanently and silently suppress the
    PoC-aware severity bump for every host sharing that CVE for the rest of
    the run whenever GitHub's raw endpoint has a transient hiccup.
    Returns [{"url":..., "stars":...}, ...] sorted by stars desc, [] on a
    confirmed 404, or None if the lookup couldn't be completed.
    """
    if cve_id in cache:
        return cache[cve_id]
    parts = cve_id.split("-")
    year = parts[1] if len(parts) == 3 and parts[0] == "CVE" else None
    if not year:
        return None
    url = f"https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{year}/{cve_id}.json"
    attempts = 3
    for attempt in range(attempts):
        await limiter.wait()
        try:
            r = await client.get(url, timeout=15)
            if r.status_code == 404:
                cache[cve_id] = []
                return []
            if r.status_code == 200:
                out = []
                for item in r.json():
                    repo_url = item.get("html_url")
                    if repo_url:
                        out.append({"url": repo_url, "stars": item.get("stargazers_count", 0)})
                out.sort(key=lambda p: -p["stars"])
                cache[cve_id] = out
                return out
            # non-200/404 (403/429/5xx) — transient, retry below
        except Exception:
            pass
        if attempt < attempts - 1:
            await asyncio.sleep(min(2 ** (attempt + 1), 10))
    return None            # gave up — left uncached, treated as unknown rather than "no PoC"


