from onboard import fdic, idp, roster


def test_fdic_parse_and_tiers():
    p = fdic.parse({"CERT": 4122, "NAME": "1st Bank in Hominy", "CITY": "Hominy", "STALP": "OK", "ASSET": 43169,
                    "WEBADDR": "http://www.1stbankhominy.com", "ACTIVE": 1, "BKCLASS": "SM", "REGAGNT": "FED",
                    "REPDTE": "09/30/2026"})
    assert p.domain == "1stbankhominy.com" and p.tier == "community" and p.active
    assert fdic.tier_for(12_000_000)[0] == "regional" and fdic.tier_for(60_000_000)[0] == "super-regional"
    assert fdic.domain_from("WWW.Example.com/") == "example.com" and fdic.domain_from("") == ""


def test_idp_classify():
    iss = "https://login.microsoftonline.com/4d165746-3b98-4f76-87c5-75c09c81886b/v2.0"
    g = idp.classify("x.com", {"NameSpaceType": "Managed", "FederationBrandName": "X"}, iss)
    assert g.provider == "entra" and g.tenant_id.startswith("4d16")
    g = idp.classify("x.com", {"NameSpaceType": "Federated", "AuthURL": "https://sts.x.com/adfs/ls/?username=a"}, None)
    assert g.provider == "adfs" and g.metadata_url == "https://sts.x.com/FederationMetadata/2007-06/FederationMetadata.xml"
    g = idp.classify("x.com", {"NameSpaceType": "Federated", "AuthURL": "https://x.okta.com/app/office365/abc/sso/wsfed/passive"}, None)
    assert g.provider == "okta"
    g = idp.classify("x.com", {"NameSpaceType": "Federated", "AuthURL": "https://sso-a6e5e99d.sso.duosecurity.com/saml2/sp/x"}, None)
    assert g.provider == "duo"
    assert idp.classify("x.com", {"NameSpaceType": "Unknown"}, None).provider == "none"


def test_roster_bundle_parse():
    js = 'let o=[{name:"1st Bank in Hominy",city:"Hominy",state:"OK",fdicCert:4122},{name:"AB&T",city:"Albany",state:"GA",fdicCert:35029},{name:"AB&T",city:"Albany",state:"GA",fdicCert:35029}]'
    rows = roster.parse_bundle(js)
    assert [r["cert"] for r in rows] == [4122, 35029]
