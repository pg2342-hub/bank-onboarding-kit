"""Institution profile from the FDIC BankFind API (public, no key)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from urllib.parse import urlparse

import requests

API = "https://api.fdic.gov/banks/institutions"
FIELDS = "CERT,NAME,CITY,STALP,ASSET,WEBADDR,ACTIVE,BKCLASS,REGAGNT,REPDTE,ENDEFYMD"

# Asset tiers, in thousands of dollars as the FDIC reports them.
TIERS = [
    (10_000_000, "community", "under $10B"),
    (50_000_000, "regional", "$10B to $50B"),
    (float("inf"), "super-regional", "over $50B"),
]


@dataclass
class Profile:
    cert: int
    name: str
    city: str
    state: str
    assets_thousands: int
    website: str
    domain: str
    active: bool
    charter_class: str
    regulator: str
    report_date: str
    tier: str
    tier_label: str
    end_date: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def tier_for(assets_thousands: int) -> tuple[str, str]:
    for ceiling, name, label in TIERS:
        if assets_thousands < ceiling:
            return name, label
    raise AssertionError("unreachable")


def domain_from(webaddr: str) -> str:
    """'http://www.ExampleBank.com/' -> 'examplebank.com'."""
    if not webaddr:
        return ""
    raw = webaddr.strip()
    if "://" not in raw:
        raw = "http://" + raw
    host = (urlparse(raw).hostname or "").lower()
    return host[4:] if host.startswith("www.") else host


def parse(record: dict) -> Profile:
    assets = int(record.get("ASSET") or 0)
    tier, label = tier_for(assets)
    web = record.get("WEBADDR") or ""
    return Profile(
        cert=int(record["CERT"]),
        name=record.get("NAME", ""),
        city=record.get("CITY", ""),
        state=record.get("STALP", ""),
        assets_thousands=assets,
        website=web,
        domain=domain_from(web),
        active=int(record.get("ACTIVE") or 0) == 1,
        charter_class=record.get("BKCLASS", ""),
        regulator=record.get("REGAGNT", ""),
        report_date=record.get("REPDTE", ""),
        tier=tier,
        tier_label=label,
        end_date="" if str(record.get("ENDEFYMD", "")).startswith("12/31/9999") else str(record.get("ENDEFYMD") or ""),
    )


def lookup(cert: int, session: requests.Session | None = None, timeout: float = 20) -> Profile | None:
    """Return the institution for an FDIC certificate number, or None if the FDIC has no record."""
    s = session or requests.Session()
    r = s.get(API, params={"filters": f"CERT:{int(cert)}", "fields": FIELDS, "format": "json"}, timeout=timeout)
    r.raise_for_status()
    rows = r.json().get("data") or []
    if not rows:
        return None
    return parse(rows[0]["data"])


def lookup_many(certs: list[int], session: requests.Session | None = None, chunk: int = 100) -> dict[int, Profile]:
    """Batch lookup with OR filters, 100 certificates per request."""
    s = session or requests.Session()
    out: dict[int, Profile] = {}
    for i in range(0, len(certs), chunk):
        part = certs[i : i + chunk]
        filt = " OR ".join(f"CERT:{int(c)}" for c in part)
        r = s.get(API, params={"filters": filt, "fields": FIELDS, "format": "json", "limit": chunk}, timeout=60)
        r.raise_for_status()
        for row in r.json().get("data") or []:
            p = parse(row["data"])
            out[p.cert] = p
    return out
