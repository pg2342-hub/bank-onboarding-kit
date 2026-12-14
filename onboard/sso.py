"""Check a bank's SAML identity provider metadata and draft the Auth0 connection.

The checks are the ones that stall an SSO setup call: metadata for the wrong
side (service provider instead of identity provider), a whole federation
aggregate instead of one IdP, a signing certificate that has expired or will
expire before go-live, two signing certificates during a rollover, and a
request-signing requirement that has to be switched on in Auth0.
"""

from __future__ import annotations

import base64
import datetime as dt
import re
from dataclasses import asdict, dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from defusedxml import ElementTree as ET

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
WARN_DAYS = 45


@dataclass
class Cert:
    subject: str
    not_before: str
    not_after: str
    days_left: int
    key: str
    sha256: str
    pem: str = field(repr=False, default="")


@dataclass
class SsoCheck:
    verdict: str  # ready | ready-with-notes | blocked
    entity_id: str = ""
    sso_url: str = ""
    binding: str = ""
    wants_signed_requests: bool = False
    certs: list[Cert] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)  # {level: block|warn|note, text}
    ask_bank: list[str] = field(default_factory=list)
    auth0_connection: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        for c in d["certs"]:
            c.pop("pem", None)
        return d


def _q(tag: str, ns: str = MD) -> str:
    return f"{{{ns}}}{tag}"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "bank"


def _cert(b64: str, today: dt.date) -> Cert:
    der = base64.b64decode("".join(b64.split()))
    c = x509.load_der_x509_certificate(der)
    pub = c.public_key()
    key = f"RSA {pub.key_size}" if isinstance(pub, rsa.RSAPublicKey) else type(pub).__name__.replace("PublicKey", "")
    na = c.not_valid_after_utc.date()
    return Cert(
        subject=c.subject.rfc4514_string(),
        not_before=c.not_valid_before_utc.date().isoformat(),
        not_after=na.isoformat(),
        days_left=(na - today).days,
        key=key,
        sha256=c.fingerprint(hashes.SHA256()).hex(":").upper(),
        pem=c.public_bytes(serialization.Encoding.PEM).decode(),
    )


def check(xml_text: str, bank_name: str = "", domain: str = "", today: dt.date | None = None,
          metadata_url: str = "", provider: str = "") -> SsoCheck:
    today = today or dt.date.today()
    out = SsoCheck("ready")

    def add(level: str, text: str, ask: str | None = None) -> None:
        out.findings.append({"level": level, "text": text})
        if ask:
            out.ask_bank.append(ask)

    try:
        root = ET.fromstring(xml_text.encode() if isinstance(xml_text, str) else xml_text)
    except Exception as e:  # noqa: BLE001
        out.verdict = "blocked"
        add("block", f"Metadata is not valid XML ({type(e).__name__}).",
            "The metadata file did not parse. Please send the metadata URL, or attach the XML file directly.")
        return out

    if root.tag == _q("EntitiesDescriptor"):
        idps = [e for e in root.iter(_q("EntityDescriptor")) if e.find(_q("IDPSSODescriptor")) is not None]
        if len(idps) != 1:
            out.verdict = "blocked"
            add("block", f"This is a federation aggregate with {len(idps)} identity providers, not one bank's metadata.",
                "The file holds a whole federation. Please send the metadata for your own identity provider only.")
            return out
        add("note", "Aggregate file held exactly one identity provider; used that one.")
        ed = idps[0]
    elif root.tag == _q("EntityDescriptor"):
        ed = root
    else:
        out.verdict = "blocked"
        add("block", "No SAML EntityDescriptor found.", "Please send SAML 2.0 identity provider metadata.")
        return out

    out.entity_id = ed.get("entityID", "")
    idp = ed.find(_q("IDPSSODescriptor"))
    if idp is None:
        out.verdict = "blocked"
        has_sp = ed.find(_q("SPSSODescriptor")) is not None
        add("block", "Metadata describes a service provider, not an identity provider." if has_sp
            else "Metadata has no identity provider section.",
            "This looks like service provider metadata (possibly ours sent back). We need the metadata for "
            "your identity provider, for example AD FS FederationMetadata.xml or the Entra app's federation metadata.")
        return out

    out.wants_signed_requests = idp.get("WantAuthnRequestsSigned", "false").lower() == "true"
    if out.wants_signed_requests:
        add("note", "The IdP wants signed requests; turn on request signing in the Auth0 connection.")

    sso = {s.get("Binding"): s.get("Location") for s in idp.findall(_q("SingleSignOnService"))}
    if POST in sso:
        out.binding, out.sso_url = POST, sso[POST]
    elif REDIRECT in sso:
        out.binding, out.sso_url = REDIRECT, sso[REDIRECT]
    else:
        out.verdict = "blocked"
        add("block", "No SingleSignOnService with an HTTP-POST or HTTP-Redirect binding.",
            "Your metadata has no browser sign-in endpoint. Please check that SAML 2.0 sign-on is enabled.")
    if out.sso_url and not out.sso_url.lower().startswith("https://"):
        out.verdict = "blocked"
        add("block", f"Sign-in endpoint is not HTTPS: {out.sso_url}", "The sign-in URL must use HTTPS.")

    for kd in idp.findall(_q("KeyDescriptor")):
        if kd.get("use", "signing") != "signing":
            continue
        for xc in kd.iter(_q("X509Certificate", DS)):
            try:
                out.certs.append(_cert(xc.text or "", today))
            except Exception:  # noqa: BLE001
                add("warn", "One signing certificate could not be decoded.")
    # Same certificate can appear twice (signing + no 'use'); keep unique.
    seen, uniq = set(), []
    for c in out.certs:
        if c.sha256 not in seen:
            seen.add(c.sha256)
            uniq.append(c)
    out.certs = uniq

    today_s = today.isoformat()
    current = [c for c in out.certs if c.not_before <= today_s and c.days_left >= 0]
    future = [c for c in out.certs if c.not_before > today_s]
    active = min(current, key=lambda c: c.not_before) if current else None
    if not out.certs:
        out.verdict = "blocked"
        add("block", "No signing certificate in the metadata.", "Your metadata has no signing certificate. Please re-export it.")
    elif active is None:
        out.verdict = "blocked"
        last = max(out.certs, key=lambda c: c.not_after)
        add("block", f"No signing certificate is valid today (latest ends {last.not_after}).",
            "The signing certificate in your metadata is not valid today. Please send current metadata.")
    else:
        for c in out.certs:
            if c.days_left < 0:
                add("note", f"An expired certificate (ended {c.not_after}) is still listed; ignored.")
        replacement = [c for c in current + future if c is not active and c.not_after > active.not_after]
        if len(current) > 1:
            add("warn", f"{len(current)} signing certificates are valid today, so a rollover is under way and either may sign.",
                "Your metadata lists two current signing certificates. Which one signs today, and when do you switch?")
        if active.days_left < WARN_DAYS:
            if replacement:
                add("note", f"Signing certificate ends {active.not_after}; its replacement is already published.")
            else:
                add("warn", f"Signing certificate ends in {active.days_left} days ({active.not_after}) and no replacement is "
                            "published yet. AD FS automatic rollover usually publishes the next one about 20 days ahead, "
                            "so plan SSO testing around the switch.",
                    f"Your signing certificate ends on {active.not_after}. Is automatic rollover on, or will you publish the new one by hand?")
        if active.key.startswith("RSA") and int(active.key.split()[1]) < 2048:
            add("warn", f"Signing key is {active.key}; 2048 bits or more is expected.")

    if out.verdict != "blocked" and any(f["level"] == "warn" for f in out.findings):
        out.verdict = "ready-with-notes"

    if out.verdict != "blocked" and active is not None:
        name = f"{_slug(bank_name or domain or out.entity_id)}-saml"
        aliases = [domain] if domain else []
        if provider == "adfs" and metadata_url:
            # Point Auth0 at the AD FS metadata instead of pinning one certificate.
            out.auth0_connection = {"name": name, "strategy": "adfs", "display_name": bank_name or out.entity_id,
                                    "options": {"adfs_server": metadata_url, "domain_aliases": aliases}}
        else:
            out.auth0_connection = {
                "name": name,
                "strategy": "samlp",
                "display_name": bank_name or out.entity_id,
                "options": {
                    "signInEndpoint": out.sso_url,
                    "signingCert": base64.b64encode(active.pem.encode()).decode(),
                    "protocolBinding": out.binding,
                    "signSAMLRequest": out.wants_signed_requests,
                    "signatureAlgorithm": "rsa-sha256",
                    "digestAlgorithm": "sha256",
                    "domain_aliases": aliases,
                },
            }
    return out
