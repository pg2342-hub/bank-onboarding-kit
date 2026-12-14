"""Build docs/index.html from data/survey.json and runs/*.json."""

from __future__ import annotations

import collections
import datetime as dt
import glob
import html
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tests.helpers import cert_b64, idp_metadata  # noqa: E402  (synthetic examples for the checker)

ROOT = Path(__file__).resolve().parents[1]
E = html.escape
PROV = [("entra", "Microsoft Entra ID"), ("adfs", "AD FS"), ("okta", "Okta"), ("duo", "Duo SSO"),
        ("ping", "Ping"), ("other-federated", "Other federated"), ("none", "No Microsoft 365 tenant")]
PNAME = dict(PROV)


def money(th: int) -> str:
    v = th * 1000
    return f"${v / 1e9:,.1f}B" if v >= 1e9 else f"${v / 1e6:,.0f}M"


def who(p: dict) -> str:
    return f"FDIC #{p['cert']}, {p['state']}, {money(p['assets_thousands'])}"



def load():
    sm = json.loads((ROOT / "data/summary.json").read_text())
    runs = [json.loads(Path(f).read_text()) for f in sorted(glob.glob(str(ROOT / "runs/*.json")))]
    return sm, runs


def provider_bar(prov: collections.Counter, total: int) -> str:
    """Signature visual: every community bank, one segment per sign-in provider, drawn to scale."""
    w, h, x = 1000, 54, 0.0
    shades = {"entra": "var(--green)", "adfs": "var(--ink)", "okta": "var(--green-wash)", "duo": "var(--ink-2)",
              "ping": "var(--green-deep)", "other-federated": "var(--rule)", "none": "var(--paper)"}
    segs, labels = [], []
    for key, name in PROV:
        n = prov.get(key, 0)
        if not n:
            continue
        sw = w * n / total
        segs.append(f'<rect x="{x:.2f}" y="0" width="{sw:.2f}" height="{h}" fill="{shades[key]}" stroke="var(--ink)" stroke-width="1"><title>{E(name)}: {n}</title></rect>')
        x += sw
    legend = "".join(
        f'<span><i style="background:{shades[k]}"></i>{E(n)} <b class="n">{prov.get(k, 0)}</b></span>' for k, n in PROV if prov.get(k, 0))
    return (f'<svg class="bar" viewBox="0 0 {w} {h}" preserveAspectRatio="none" role="img" '
            f'aria-label="Sign-in provider for {total} community banks">{"".join(segs)}</svg>'
            f'<div class="blegend">{legend}</div>')


def cert_timeline(certs) -> str:
    """Days until each AD FS signing certificate ends, one dot per bank, 0 to 1000 days."""
    w, h, pad, axis = 700, 190, 20, 156
    scale = lambda d: pad + (w - 2 * pad) * min(d, 1000) / 1000  # noqa: E731
    dots, stack = [], collections.Counter()
    for c in certs:
        d = c["days_left"]
        if d < 0:
            continue
        bucket = round(d / 15)
        y = axis - 9 - stack[bucket] * 9
        stack[bucket] += 1
        fill = "var(--ink)" if c["no_replacement_yet"] else "var(--green)"
        dots.append(f'<circle cx="{scale(d):.1f}" cy="{y}" r="4" fill="{fill}"><title>{d} days</title></circle>')
    ticks = "".join(
        f'<line x1="{scale(t):.1f}" y1="{axis}" x2="{scale(t):.1f}" y2="{axis + 6}" stroke="var(--ink-2)"/>'
        f'<text x="{scale(t):.1f}" y="{axis + 24}" text-anchor="middle">{t}</text>' for t in (0, 250, 500, 750, 1000))
    return (f'<div class="scroll"><svg class="tl" viewBox="0 0 {w} {h}" role="img" aria-label="Days until each AD FS signing certificate ends">'
            f'<line x1="{pad}" y1="{axis}" x2="{w - pad}" y2="{axis}" stroke="var(--ink-2)"/>{ticks}{"".join(dots)}</svg></div>'
            f'<div class="blegend"><span><i style="background:var(--ink)"></i>ends within 45 days, no replacement published yet</span>'
            f'<span><i style="background:var(--green)"></i>other servers</span><span>Axis: days until the signing certificate ends</span></div>')


def tile(r: dict, i: int) -> str:
    p = r["profile"]
    st = r["checklist"]["state"]
    sq = "".join(f'<i class="{"ok" if s["ok"] else "bad"}" title="{E(s["name"])}"></i>' for s in (r.get("smoke") or {}).get("steps", []))
    owed = sum(1 for s in r["checklist"]["steps"] if s["status"] in ("open", "blocked") and s["owner"] != "Platform")
    badge = {"waiting on bank": ("wait", "BANK OWES"), "blocked": ("nogo", "BLOCKED"), "ready for kickoff": ("go", "READY")}[st]
    return (f'<button class="tile" type="button" data-i="{i}" aria-pressed="false">'
            f'<span class="tw">{E(who(p))}</span>'
            f'<span class="tp">{E(PNAME.get(r["idp"]["provider"], r["idp"]["provider"]))}</span>'
            f'<span class="sq" aria-label="smoke test checks">{sq}</span>'
            f'<span class="tf"><span class="gate {badge[0]}">{badge[1]}</span><span class="n">{owed} owed by bank</span></span></button>')


def detail_data(runs):
    out = []
    for r in runs:
        p = r["profile"]
        out.append({
            "who": who(p), "tier": p["tier_label"],
            "provider": PNAME.get(r["idp"]["provider"], r["idp"]["provider"]),
            "steps": r["checklist"]["steps"], "note": r["checklist"]["note_to_bank_it"],
            "smoke": (r.get("smoke") or {}).get("steps", []), "seconds": r.get("seconds"),
            "sftp": r.get("sftp"),
            "sso": r.get("sso"),
        })
    return out


def examples() -> dict:
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
    import textwrap
    k = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    line = k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    t, b64 = line.split()
    wrapped = t + " " + "\n".join(textwrap.wrap(b64, 76)) + " it-admin@examplebank"
    priv = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "(example only: the first lines of a private key file, shortened)\n"
            "-----END OPENSSH PRIVATE KEY-----\n")
    small = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
        ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode() + " ops@examplebank"
    good = idp_metadata([cert_b64(30), cert_b64(700)])
    sp = ('<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:auth0:platform:examplebank-saml">\n'
          '  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">\n'
          '    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://login.example.com/login/callback" index="0"/>\n'
          '  </SPSSODescriptor>\n</EntityDescriptor>')
    return {"key": [["Key broken across lines by email", wrapped], ["Private key sent by mistake", priv], ["2048-bit RSA key", small]],
            "sso": [["AD FS metadata mid-rollover", good], ["Our own metadata sent back", sp], ["Expired certificate", idp_metadata([cert_b64(-12)])]]}


def build() -> None:
    sm, runs = load()
    prov = collections.Counter(sm["providers"])
    looked = sm["community_with_domain"]
    runs = sorted(runs, key=lambda r: (r["idp"]["provider"], r["profile"]["state"]))
    n_runs = len(runs)
    smoke_ok = sum(1 for r in runs if (r.get("smoke") or {}).get("passed"))
    checks = sum(len((r.get("smoke") or {}).get("steps", [])) for r in runs)
    secs = sorted(r["seconds"] for r in runs if r.get("seconds"))
    med = secs[len(secs) // 2] if secs else 0
    owed = collections.Counter(s["step"] for r in runs for s in r["checklist"]["steps"]
                               if s["status"] in ("open", "blocked") and s["owner"] != "Platform")
    groups = sm["shared_groups"]
    big = groups[0] if groups else {"banks": 0, "provider": ""}
    soon = [c for c in sm["adfs_certs"] if c["no_replacement_yet"]]
    soon_txt = f"{len(soon)} bank{'s' if len(soon) != 1 else ''}"
    if soon and all(c["group_size"] == big["banks"] for c in soon) and big["provider"] == "adfs":
        soon_txt += f", all of them on the one server shared by {big['banks']} banks,"
    shared_rows = "".join(f'<tr><td class="n">{g["banks"]}</td><td>{E(PNAME.get(g["provider"], g["provider"]))}</td></tr>' for g in groups)
    inactive_rows = "".join(
        f'<tr><td class="n">{m["cert"]}</td><td>{E(m["state"])}</td><td>{E(m["flag"])}</td><td class="n">{E(m["end_date"])}</td></tr>'
        for m in sm["inactive"])
    owed_rows = "".join(f'<tr><td>{E(k)}</td><td class="n">{v} of {n_runs}</td></tr>' for k, v in owed.most_common())

    for f in ("sshkey.py", "sso.py"):
        shutil.copy(ROOT / "onboard" / f, ROOT / "docs/py" / f)

    rep = {
        "N_MEMBERS": sm["members"], "AS_OF": E(sm["roster_as_of"] or sm["generated"][:10]), "GEN": sm["generated"][:10],
        "N_ACTIVE": sm["fdic_active"], "N_COMMUNITY": sm["community_active"], "N_LOOKED": looked,
        "PCT_ENTRA": f'{100 * prov.get("entra", 0) / max(1, looked):.0f}', "N_NONE": prov.get("none", 0),
        "BAR": provider_bar(prov, looked), "N_SHARED_GROUPS": len(groups), "N_SHARED_BANKS": sum(g["banks"] for g in groups),
        "BIG_N": big["banks"], "BIG_KIND": "AD FS server" if big["provider"] == "adfs" else "sign-in system",
        "SHARED_ROWS": shared_rows, "N_ADFS": sm["adfs_banks"], "N_ADFS_SERVERS": sm["adfs_servers"],
        "N_ADFS_OK": sm["adfs_metadata_read"], "N_ADFS_SERVERS_OK": sm["adfs_servers_read"], "SOON": soon_txt,
        "TIMELINE": cert_timeline(sm["adfs_certs"]), "N_INACTIVE": len(sm["inactive"]), "INACTIVE_ROWS": inactive_rows,
        "N_RUNS": n_runs, "SMOKE_OK": smoke_ok, "CHECKS": checks, "MED_SECS": f"{med:.1f}",
        "TILES": "".join(tile(r, i) for i, r in enumerate(runs)), "OWED_ROWS": owed_rows,
        "RUNS_JSON": json.dumps(detail_data(runs)).replace("</", "<\\/"),
        "EXAMPLES_JSON": json.dumps(examples()).replace("</", "<\\/"),
    }
    page = (ROOT / "docs/template.html").read_text()
    for k, v in rep.items():
        page = page.replace("{{" + k + "}}", str(v))
    left = set(__import__("re").findall(r"\{\{([A-Z_]+)\}\}", page))
    assert not left, f"unfilled placeholders: {left}"
    (ROOT / "docs/index.html").write_text(page)
    print("docs/index.html written", len(page), "bytes")


if __name__ == "__main__":
    build()
