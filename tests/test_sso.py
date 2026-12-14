from onboard import sso
from tests.helpers import TODAY, cert_b64, idp_metadata


def test_clean_adfs_metadata_drafts_auth0_connection():
    r = sso.check(idp_metadata([cert_b64(300)]), "Example Bank", "examplebank.com", today=TODAY)
    assert r.verdict == "ready"
    c = r.auth0_connection
    assert c["strategy"] == "samlp" and c["options"]["signInEndpoint"].startswith("https://")
    assert c["options"]["domain_aliases"] == ["examplebank.com"]


def test_expired_cert_blocks():
    r = sso.check(idp_metadata([cert_b64(-3)]), today=TODAY)
    assert r.verdict == "blocked" and r.ask_bank


def test_cert_expiring_soon_warns():
    r = sso.check(idp_metadata([cert_b64(20)]), today=TODAY)
    assert r.verdict == "ready-with-notes"
    assert any("ends in 20 days" in f["text"] and "no replacement" in f["text"] for f in r.findings)


def test_rollover_pins_the_certificate_in_service_not_the_newest():
    old, new = cert_b64(200), cert_b64(700, start_days_ago=2)
    r = sso.check(idp_metadata([new, old]), today=TODAY)
    assert r.verdict == "ready-with-notes" and len(r.certs) == 2
    assert any("rollover" in f["text"] for f in r.findings)
    import base64
    pinned = base64.b64decode(r.auth0_connection["options"]["signingCert"]).decode()
    from onboard.sso import _cert
    assert pinned == _cert(old, TODAY).pem


def test_expiring_with_replacement_published_is_only_a_note():
    old, nxt = cert_b64(15), cert_b64(380, start_days_ago=-5)  # replacement starts in 5 days
    r = sso.check(idp_metadata([old, nxt]), today=TODAY)
    assert r.verdict == "ready"
    assert any("replacement is already published" in f["text"] for f in r.findings)


def test_adfs_with_metadata_url_uses_adfs_strategy():
    r = sso.check(idp_metadata([cert_b64(300)]), "Example Bank", "examplebank.com", today=TODAY,
                  metadata_url="https://sts.examplebank.com/FederationMetadata/2007-06/FederationMetadata.xml", provider="adfs")
    assert r.auth0_connection["strategy"] == "adfs"
    assert r.auth0_connection["options"]["adfs_server"].endswith("FederationMetadata.xml")


def test_sp_metadata_sent_by_mistake_blocks():
    xml = ('<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="urn:auth0:x">'
           '<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/></EntityDescriptor>')
    r = sso.check(xml, today=TODAY)
    assert r.verdict == "blocked" and "service provider" in r.findings[0]["text"]


def test_federation_aggregate_blocks():
    one = idp_metadata([cert_b64(300)], entity="a").replace('xmlns:ds="http://www.w3.org/2000/09/xmldsig#" ', "")
    agg = ('<EntitiesDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
           + one.replace(' xmlns="urn:oasis:names:tc:SAML:2.0:metadata"', "")
           + one.replace(' xmlns="urn:oasis:names:tc:SAML:2.0:metadata"', "").replace('entityID="a"', 'entityID="b"')
           + "</EntitiesDescriptor>")
    r = sso.check(agg, today=TODAY)
    assert r.verdict == "blocked" and "aggregate with 2" in r.findings[0]["text"]


def test_http_endpoint_and_signed_requests():
    r = sso.check(idp_metadata([cert_b64(300)], sso="http://sts.examplebank.com/adfs/ls/"), today=TODAY)
    assert r.verdict == "blocked"
    r = sso.check(idp_metadata([cert_b64(300)], signed_requests=True), today=TODAY)
    assert r.wants_signed_requests and r.auth0_connection["options"]["signSAMLRequest"] is True


def test_billion_laughs_is_refused():
    bomb = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><EntityDescriptor>&b;</EntityDescriptor>'
    assert sso.check(bomb, today=TODAY).verdict == "blocked"
