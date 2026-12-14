"""Find which identity provider a bank signs in with, from public sign-in discovery.

This is the same lookup a Microsoft sign-in page runs when someone types their
work email (it checks the domain only; no account is tried): it says whether the email domain belongs to a Microsoft 365 tenant,
and if that tenant hands sign-in to another system (AD FS, Okta, Ping), where.
Knowing this before the SSO call means the call starts with the right Auth0
connection type and the right questions for bank IT.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from urllib.parse import urlparse

import requests

REALM = "https://login.microsoftonline.com/getuserrealm.srf"
OIDC = "https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration"


@dataclass
class IdpGuess:
    domain: str
    provider: str  # entra | adfs | okta | duo | ping | other-federated | none | unknown
    namespace: str  # Managed | Federated | Unknown | Error
    tenant_id: str = ""
    brand: str = ""
    auth_host: str = ""
    metadata_url: str = ""
    auth0_strategy: str = ""
    note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def classify(domain: str, realm: dict, issuer: str | None) -> IdpGuess:
    ns = realm.get("NameSpaceType", "Unknown")
    tenant = ""
    if issuer and "login.microsoftonline.com/" in issuer:
        tenant = issuer.split("login.microsoftonline.com/")[1].split("/")[0]
    brand = realm.get("FederationBrandName", "") or ""
    if ns == "Managed":
        return IdpGuess(domain, "entra", ns, tenant, brand, "login.microsoftonline.com", "",
                        "waad", "Users sign in to Microsoft Entra ID directly.")
    if ns == "Federated":
        auth = realm.get("AuthURL", "") or ""
        host = (urlparse(auth).hostname or "").lower()
        ends = lambda *sfx: any(host == x or host.endswith("." + x) for x in sfx)  # noqa: E731
        if "/adfs/" in auth.lower():
            return IdpGuess(domain, "adfs", ns, tenant, brand, host,
                            f"https://{host}/FederationMetadata/2007-06/FederationMetadata.xml", "adfs",
                            "Microsoft 365 sign-in is handed to an AD FS server.")
        if ends("okta.com", "oktapreview.com", "okta-emea.com"):
            return IdpGuess(domain, "okta", ns, tenant, brand, host, f"https://{host}/.well-known/openid-configuration",
                            "okta", "Microsoft 365 sign-in is handed to Okta.")
        if ends("duosecurity.com"):
            return IdpGuess(domain, "duo", ns, tenant, brand, host, "", "samlp",
                            "Microsoft 365 sign-in is handed to Duo SSO; Duo can act as the SAML identity provider.")
        if ends("pingone.com", "pingidentity.com", "pingone.eu") or host.startswith("ping.") or ".ping." in host:
            return IdpGuess(domain, "ping", ns, tenant, brand, host, "", "samlp",
                            "Microsoft 365 sign-in is handed to Ping.")
        return IdpGuess(domain, "other-federated", ns, tenant, brand, host, "", "samlp",
                        "Microsoft 365 sign-in is handed to another provider; ask bank IT for SAML metadata.")
    return IdpGuess(domain, "none", ns, tenant, brand, "", "", "samlp",
                    "No Microsoft 365 tenant for the website's domain (staff email may use another domain); ask bank IT.")


def discover(domain: str, session: requests.Session | None = None, timeout: float = 15) -> IdpGuess:
    if not domain:
        return IdpGuess(domain, "unknown", "Unknown", note="The FDIC has no website on file, so there is no domain to check.")
    s = session or requests.Session()
    try:
        realm = s.get(REALM, params={"login": f"onboarding-check@{domain}", "json": 1}, timeout=timeout).json()
    except Exception as e:  # noqa: BLE001
        return IdpGuess(domain, "unknown", "Error", note=f"Lookup failed: {type(e).__name__}.")
    issuer = None
    try:
        r = s.get(OIDC.format(domain=domain), timeout=timeout)
        if r.status_code == 200:
            issuer = r.json().get("issuer")
    except Exception:  # noqa: BLE001
        pass
    return classify(domain, realm, issuer)
