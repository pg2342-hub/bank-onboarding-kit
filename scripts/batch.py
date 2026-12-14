"""Network run: profile every roster member with the FDIC, find each active community
bank's sign-in provider, check the AD FS metadata those servers publish, then onboard a
sample of community banks end to end (Pulumi SFTP drop, smoke test, teardown).

Full results go to out/ (not committed). What is committed is aggregate counts
(data/summary.json) and the sample runs keyed by FDIC certificate number, with no bank
names, tenant IDs or sign-in hostnames (runs/*.json).

Usage: PULUMI_CONFIG_PASSPHRASE=... python scripts/batch.py --sample 30
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import hashlib
import json
import random
from pathlib import Path

import requests

from onboard import pipeline, roster, sso

ROOT = Path(__file__).resolve().parents[1]


def group_key(idp: dict) -> str:
    if idp.get("provider") == "entra":
        k = idp.get("tenant_id", "")
    else:
        k = idp.get("auth_host", "")
    return hashlib.sha256(k.encode()).hexdigest()[:10] if k else ""


def public_profile(p: dict) -> dict:
    return {k: p[k] for k in ("cert", "state", "assets_thousands", "tier", "tier_label", "active")}


def public_run(rec: dict) -> dict:
    p = rec["profile"]
    steps = []
    for s in rec["checklist"]["steps"]:
        s = dict(s)
        if s["step"] == "Institution found in FDIC records" and s["status"] == "done":
            s["detail"] = f"Active FDIC institution, {p['tier']} tier ({p['tier_label']})."
        steps.append(s)
    out = {
        "cert": rec["cert"], "profile": public_profile(p),
        "idp": {"provider": rec["idp"]["provider"], "auth0_strategy": rec["idp"].get("auth0_strategy", "")},
        "ssh_key": {k: rec["ssh_key"][k] for k in ("verdict", "key_type", "findings")},
        "stand_in_key": rec.get("stand_in_key", False),
        "sftp": {k: rec["sftp"][k] for k in ("stack", "username", "host_key_fingerprint")} if rec.get("sftp") else None,
        "smoke": rec.get("smoke"), "torn_down": rec.get("torn_down", False), "error": rec.get("error"),
        "checklist": {"state": rec["checklist"]["state"], "steps": steps, "note_to_bank_it": rec["checklist"]["note_to_bank_it"]},
        "seconds": rec.get("seconds"), "started": rec.get("started"),
    }
    if rec.get("sso"):
        out["sso"] = {"verdict": rec["sso"]["verdict"], "findings": rec["sso"]["findings"],
                      "auth0_strategy": (rec["sso"].get("auth0_connection") or {}).get("strategy", "")}
    return out


def summarize(sv: dict, as_of: str) -> dict:
    M = sv["members"]
    act = [m for m in M if m["profile"] and m["profile"]["active"]]
    com = [m for m in act if m["profile"]["tier"] == "community"]
    looked = [m for m in com if m.get("idp")]
    groups = collections.defaultdict(list)
    for m in looked:
        k = group_key(m["idp"])
        if k and m["idp"]["provider"] != "none":
            groups[k].append(m)
    shared = sorted([g for g in groups.values() if len(g) > 1], key=len, reverse=True)
    adfs = [m for m in looked if m["idp"]["provider"] == "adfs"]
    hosts = {m["idp"].get("auth_host") for m in adfs}
    reach = [m for m in adfs if (m.get("sso") or {}).get("reachable")]
    certs = []
    for m in reach:
        s = m["sso"]
        warn = any(f["level"] == "warn" and "no replacement" in f["text"] for f in s["findings"])
        days = [c["days_left"] for c in s["certs"] if c["days_left"] >= 0]
        certs.append({"days_left": min(days) if days else -1, "no_replacement_yet": warn,
                      "group_size": len(groups.get(group_key(m["idp"]), [])) or 1})
    return {
        "generated": sv["generated"], "roster_as_of": as_of, "members": len(M),
        "fdic_active": len(act), "tiers": collections.Counter(m["profile"]["tier"] for m in act),
        "community_active": len(com), "community_with_domain": len(looked),
        "no_website": sum(1 for m in com if not m["profile"]["domain"]),
        "providers": collections.Counter(m["idp"]["provider"] for m in looked),
        "shared_groups": [{"banks": len(g), "provider": g[0]["idp"]["provider"]} for g in shared],
        "adfs_banks": len(adfs), "adfs_servers": len(hosts), "adfs_metadata_read": len(reach),
        "adfs_servers_read": len({m["idp"].get("auth_host") for m in reach}),
        "adfs_certs": sorted(certs, key=lambda c: c["days_left"]),
        "inactive": [{"cert": m["roster"]["cert"], "state": m["roster"]["state"],
                      "flag": "no FDIC record" if not m["profile"] else "inactive in FDIC records",
                      "end_date": (m["profile"] or {}).get("end_date", "")}
                     for m in M if not m["profile"] or not m["profile"]["active"]],
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=30)
    ap.add_argument("--seed", type=int, default=14)
    a = ap.parse_args()

    out = ROOT / "out"
    out.mkdir(exist_ok=True)
    rows, as_of = roster.fetch()
    sv = pipeline.survey(rows, out / "survey_full.json")

    s = requests.Session()
    adfs = [m for m in sv["members"] if (m.get("idp") or {}).get("provider") == "adfs"]

    def fetch(m):
        url = m["idp"]["metadata_url"]
        xml = pipeline.fetch_metadata(url, s)
        if not xml:
            return m["profile"]["cert"], {"reachable": False}
        return m["profile"]["cert"], {"reachable": True, **sso.check(xml, metadata_url=url, provider="adfs").to_dict()}

    with cf.ThreadPoolExecutor(6) as ex:
        by_cert = dict(ex.map(fetch, adfs))
    for m in sv["members"]:
        if m["profile"] and m["profile"]["cert"] in by_cert:
            m["sso"] = by_cert[m["profile"]["cert"]]
    (out / "survey_full.json").write_text(json.dumps(sv, indent=1))
    (ROOT / "data").mkdir(exist_ok=True)
    (ROOT / "data/summary.json").write_text(json.dumps(summarize(sv, as_of), indent=1))

    pool = [m for m in sv["members"] if m["profile"] and m["profile"]["active"]
            and m["profile"]["tier"] == "community" and m.get("idp")]
    rnd = random.Random(a.seed)
    by: dict[str, list] = {}
    for m in pool:
        by.setdefault(m["idp"]["provider"], []).append(m)
    for v in by.values():
        rnd.shuffle(v)
    picks: list = []
    while len(picks) < a.sample and any(by.values()):
        for k in sorted(by):
            if by[k] and len(picks) < a.sample:
                picks.append(by[k].pop())

    runs = ROOT / "runs"
    runs.mkdir(exist_ok=True)
    for old in list(runs.glob("*.json")) + list(runs.glob("*.md")):
        old.unlink()  # each network run replaces the previous sample
    state = (out / "pulumi-state").resolve()
    for n, m in enumerate(picks):
        cert = m["profile"]["cert"]
        rec = pipeline.run(cert, state_dir=state, port=23000 + n, profile=m["profile"], idp_guess=m["idp"], session=s)
        (out / f"run_{cert}.json").write_text(json.dumps(rec, indent=1))
        (runs / f"{cert}.json").write_text(json.dumps(public_run(rec), indent=1))
        print(cert, rec["checklist"]["state"], rec.get("seconds"), rec.get("error", ""), flush=True)


if __name__ == "__main__":
    main()
