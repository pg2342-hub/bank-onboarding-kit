"""The onboarding run, end to end, and the network survey that feeds it."""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import json
import logging
import time
from pathlib import Path

import requests
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import checklist, fdic, idp, sshkey, sso

logging.getLogger("paramiko").setLevel(logging.CRITICAL)


def new_keypair() -> tuple[str, str]:
    k = ed25519.Ed25519PrivateKey.generate()
    priv = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()).decode()
    pub = k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    return priv, pub


def fetch_metadata(url: str, session: requests.Session) -> str | None:
    try:
        r = session.get(url, timeout=20)
        if r.status_code == 200 and "EntityDescriptor" in r.text:
            return r.text
    except Exception:  # noqa: BLE001
        return None
    return None


def survey(roster: list[dict], out: Path, idp_tiers=("community",), workers: int = 6) -> dict:
    """FDIC profile for every roster member, and identity-provider discovery for the chosen tiers."""
    s = requests.Session()
    profiles = fdic.lookup_many([r["cert"] for r in roster], s)
    rows = []
    for r in roster:
        p = profiles.get(r["cert"])
        flags = []
        if p is None:
            flags.append("no FDIC record")
        else:
            if not p.active:
                flags.append("inactive in FDIC records")
            if not p.domain:
                flags.append("no website on file with the FDIC")
        rows.append({"roster": r, "profile": p.to_dict() if p else None, "flags": flags})

    todo = [x for x in rows if x["profile"] and x["profile"]["active"] and x["profile"]["tier"] in idp_tiers and x["profile"]["domain"]]

    def look(x):
        time.sleep(0.2)
        return x["profile"]["cert"], idp.discover(x["profile"]["domain"], s).to_dict()

    found = {}
    with cf.ThreadPoolExecutor(workers) as ex:
        for cert, g in ex.map(look, todo):
            found[cert] = g
    for x in rows:
        if x["profile"]:
            x["idp"] = found.get(x["profile"]["cert"])
    result = {"generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "members": rows}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=1))
    return result


def run(cert: int, *, state_dir: Path, port: int, ssh_key_text: str | None = None,
        metadata_xml: str | None = None, keep: bool = False, profile: dict | None = None,
        idp_guess: dict | None = None, session: requests.Session | None = None) -> dict:
    """Onboard one institution: profile, SSO, key, SFTP drop, smoke test, checklist."""
    from . import infra, smoke  # Pulumi and paramiko only when infrastructure runs

    s = session or requests.Session()
    t0 = time.time()
    rec: dict = {"cert": cert, "started": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")}

    prof = profile or (lambda p: p.to_dict() if p else None)(fdic.lookup(cert, s))
    rec["profile"] = prof
    if not prof or not prof["active"]:
        rec["checklist"] = checklist.build(rec)
        return rec

    rec["idp"] = idp_guess or idp.discover(prof["domain"], s).to_dict()
    if metadata_xml is None and rec["idp"].get("provider") == "adfs" and rec["idp"].get("metadata_url"):
        metadata_xml = fetch_metadata(rec["idp"]["metadata_url"], s)
        rec["sso_source"] = "bank AD FS public metadata" if metadata_xml else "AD FS metadata not reachable"
    if metadata_xml:
        rec["sso"] = sso.check(metadata_xml, prof["name"], prof["domain"],
                               metadata_url=rec["idp"].get("metadata_url", ""), provider=rec["idp"].get("provider", "")).to_dict()

    bank_priv, wrong_priv = None, new_keypair()[0]
    if ssh_key_text is None:
        bank_priv, ssh_key_text = new_keypair()
        rec["stand_in_key"] = True
    kc = sshkey.check(ssh_key_text)
    rec["ssh_key"] = kc.to_dict()

    if kc.verdict in ("accept", "converted"):
        try:
            ep = infra.up(cert, kc.openssh_line, port, state_dir)
            rec["sftp"] = ep.to_dict()
            if bank_priv:
                rec["smoke"] = smoke.run(ep.host, ep.port, ep.username, bank_priv, ep.host_key_fingerprint,
                                         ep.container, wrong_priv).to_dict()
        except Exception as e:  # noqa: BLE001
            rec["error"] = f"{type(e).__name__}: {e}"[:500]
        finally:
            if not keep:
                try:
                    infra.destroy(cert, state_dir)
                    rec["torn_down"] = True
                except Exception as e:  # noqa: BLE001
                    rec["teardown_error"] = f"{type(e).__name__}: {e}"[:300]

    rec["checklist"] = checklist.build(rec)
    rec["seconds"] = round(time.time() - t0, 1)
    return rec
