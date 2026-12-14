"""The public member roster of a reciprocal deposit network (nbid.com/bank-list).

The roster page renders its table from a JavaScript bundle, so we read the
bundle and pull out the {name, city, state, fdicCert} records. The roster is
published because deposit-insurance rules require it (12 C.F.R. 328).
"""

from __future__ import annotations

import csv
import re
from pathlib import Path
from urllib.parse import urljoin

import requests

PAGE = "https://www.nbid.com/bank-list"
UA = {"User-Agent": "bank-onboarding-kit (+https://github.com/pg2342-hub/bank-onboarding-kit)"}
REC = re.compile(r'\{name:"((?:[^"\\]|\\.)*)",city:"((?:[^"\\]|\\.)*)",state:"([A-Z]{2})",fdicCert:(\d+)\}')


def parse_bundle(js: str) -> list[dict]:
    seen, out = set(), []
    for name, city, state, cert in REC.findall(js):
        if int(cert) in seen:
            continue
        seen.add(int(cert))
        out.append({"name": name.encode().decode("unicode_escape"), "city": city, "state": state, "cert": int(cert)})
    return out


def fetch(session: requests.Session | None = None) -> tuple[list[dict], str]:
    s = session or requests.Session()
    html = s.get(PAGE, headers=UA, timeout=30).text
    as_of = ""
    text = re.sub(r"<!--.*?-->", "", html)
    m = re.search(r"Roster as of ([A-Z][a-z]+ \d{1,2}, \d{4})", text)
    if m:
        as_of = m.group(1)
    chunk = re.search(r'(/_next/static/chunks/app/bank-list/page-[0-9a-f]+\.js)', html)
    if not chunk:
        raise RuntimeError("roster bundle not found on the page")
    js = s.get(urljoin(PAGE, chunk.group(1)), headers=UA, timeout=30).text
    rows = parse_bundle(js)
    if len(rows) < 100:
        raise RuntimeError(f"only {len(rows)} roster rows parsed; page layout may have changed")
    return rows, as_of


def save(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["cert", "name", "city", "state"])
        w.writeheader()
        for r in sorted(rows, key=lambda r: r["name"].lower()):
            w.writerow({k: r[k] for k in ["cert", "name", "city", "state"]})


def load(path: Path) -> list[dict]:
    with path.open() as f:
        return [{**r, "cert": int(r["cert"])} for r in csv.DictReader(f)]
