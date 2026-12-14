"""Turn one onboarding run into a go-live checklist and the note to bank IT."""

from __future__ import annotations

DONE, OPEN, BLOCKED, HUMAN = "done", "open", "blocked", "at kickoff"


def build(run: dict) -> dict:
    p = run.get("profile") or {}
    idp = run.get("idp") or {}
    key = run.get("ssh_key") or {}
    sso = run.get("sso") or {}
    sftp = run.get("sftp") or {}
    smoke = run.get("smoke") or {}
    steps = []

    def add(step, owner, status, detail):
        steps.append({"step": step, "owner": owner, "status": status, "detail": detail})

    if not p:
        add("Institution found in FDIC records", "Platform", BLOCKED, "No FDIC record for this certificate.")
    elif not p.get("active"):
        add("Institution found in FDIC records", "Platform", BLOCKED, f"{p['name']} is not an active FDIC institution.")
    else:
        add("Institution found in FDIC records", "Platform", DONE,
            f"{p['name']}, {p['city']} {p['state']}, ${p['assets_thousands'] / 1e6:,.2f}B assets ({p['tier']}).")

    prov = idp.get("provider", "unknown")
    names = {"entra": "Microsoft Entra ID", "adfs": "AD FS (on premises)", "okta": "Okta", "duo": "Duo SSO", "ping": "Ping",
             "other-federated": "another federated provider", "none": "no Microsoft 365 tenant found"}
    if prov in ("entra", "adfs", "okta", "duo", "ping"):
        add("Identity provider identified", "Platform", DONE, f"{names[prov]}; Auth0 strategy {idp.get('auth0_strategy')}.")
    else:
        add("Identity provider identified", "Bank IT", OPEN, f"{names.get(prov, 'unknown')}. Ask which provider staff sign in with.")

    if sso:
        if sso["verdict"] == "blocked":
            add("SSO metadata checked", "Bank IT", BLOCKED, "; ".join(f["text"] for f in sso["findings"] if f["level"] == "block"))
        else:
            notes = [f["text"] for f in sso["findings"] if f["level"] == "warn"]
            add("SSO metadata checked", "Platform", DONE if not notes else OPEN,
                "Auth0 connection drafted." + (" " + " ".join(notes) if notes else ""))
    if prov == "entra":
        add("Entra app registration for SSO", "Bank IT", OPEN,
            "Bank IT registers an app in Entra and shares the client ID; the secret comes over a secure file share.")
    elif prov == "okta":
        add("Okta app for SSO", "Bank IT", OPEN, "Bank IT creates an OIDC app in Okta and shares the client ID.")
    elif prov in ("adfs", "duo", "ping"):
        add("Relying party trust for SSO", "Bank IT", OPEN,
            "Bank IT adds the platform as a SAML relying party, using the service provider metadata we send.")

    if key:
        status = {"accept": DONE, "converted": DONE, "reject": BLOCKED, "stop": BLOCKED}[key["verdict"]]
        detail = " ".join(key.get("findings", []))
        if run.get("stand_in_key"):
            detail = "Stand-in test key (the bank's own key replaces it). " + detail
        add("SFTP public key checked", "Bank IT" if status == BLOCKED else "Platform", status, detail)
    if sftp:
        add("SFTP drop provisioned", "Platform", DONE,
            f"Pulumi stack {sftp['stack']}, user {sftp['username']}, host key {sftp['host_key_fingerprint']}.")
    if run.get("error"):
        add("SFTP drop provisioned", "Platform", BLOCKED, run["error"])
    if smoke:
        failed = [s["name"] for s in smoke["steps"] if not s["ok"]]
        add("SFTP smoke test", "Platform", DONE if smoke["passed"] else BLOCKED,
            f"{sum(s['ok'] for s in smoke['steps'])} of {len(smoke['steps'])} checks passed" + (f"; failed: {', '.join(failed)}" if failed else "."))
    add("Digital banking integration (for example Q2)", "Bank + vendor", HUMAN, "Confirm the bank's digital banking provider and schedule the integration.")

    blocked = [s for s in steps if s["status"] == BLOCKED]
    open_ = [s for s in steps if s["status"] == OPEN]
    state = "blocked" if blocked else ("waiting on bank" if open_ else "ready for kickoff")

    asks = list((sso or {}).get("ask_bank", []))
    if key.get("ask_bank"):
        asks.insert(0, key["ask_bank"])
    if prov == "entra":
        asks.append("Please register an app for us in Microsoft Entra ID and send the client ID. We will send the redirect URL.")
    elif prov == "okta":
        asks.append("Please create an OIDC app for us in Okta and send the client ID. We will send the redirect URL.")
    elif prov in ("adfs", "duo", "ping"):
        asks.append("Please add us as a SAML relying party using the service provider metadata attached.")
        if prov != "adfs" or not sso:
            asks.append("Please send your identity provider's SAML metadata URL.")
    else:
        asks.append("Which system do your staff sign in with (for example Microsoft Entra ID, AD FS, Okta)? Please send its SAML metadata.")

    note = []
    if sftp and smoke.get("passed"):
        note.append(f"Your SFTP drop is ready: user {sftp['username']}, inbound/ for files you send, outbound/ for files we send.")
        note.append(f"On first connect, check that the server's host key is {sftp['host_key_fingerprint']}.")
    if asks:
        note.append("To finish setup we need:")
        note.extend(f"{i}. {a}" for i, a in enumerate(asks, 1))
    return {"state": state, "steps": steps, "note_to_bank_it": "\n".join(note)}


def to_markdown(run: dict, cl: dict) -> str:
    p = run.get("profile") or {}
    lines = [f"# Go-live checklist: {p.get('name', run.get('cert'))} (FDIC cert {run.get('cert')})", "",
             f"State: **{cl['state']}**", "", "| Step | Owner | Status | Detail |", "|---|---|---|---|"]
    for s in cl["steps"]:
        lines.append(f"| {s['step']} | {s['owner']} | {s['status']} | {s['detail'].replace('|', '/')} |")
    lines += ["", "## Note to bank IT", "", cl["note_to_bank_it"] or "(nothing outstanding)", ""]
    return "\n".join(lines)
