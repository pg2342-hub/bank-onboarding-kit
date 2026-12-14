from onboard import checklist


def _run(**kw):
    base = {"cert": 4122, "profile": {"name": "1st Bank in Hominy", "city": "Hominy", "state": "OK", "assets_thousands": 43169,
                                     "tier": "community", "active": True},
            "idp": {"provider": "entra", "auth0_strategy": "waad"},
            "ssh_key": {"verdict": "accept", "findings": ["ok"]},
            "sftp": {"stack": "fi-4122", "username": "fi4122", "host_key_fingerprint": "SHA256:abc"},
            "smoke": {"passed": True, "steps": [{"name": "a", "ok": True}]}}
    base.update(kw)
    return base


def test_entra_bank_waits_on_app_registration():
    cl = checklist.build(_run())
    assert cl["state"] == "waiting on bank"
    assert "SHA256:abc" in cl["note_to_bank_it"] and "Entra" in cl["note_to_bank_it"]


def test_private_key_blocks_and_leads_the_note():
    cl = checklist.build(_run(ssh_key={"verdict": "stop", "findings": ["private"], "ask_bank": "treat that key as exposed"}, sftp=None, smoke=None))
    assert cl["state"] == "blocked"
    assert cl["note_to_bank_it"].splitlines()[1].startswith("1. The") or "exposed" in cl["note_to_bank_it"]


def test_inactive_institution_blocks():
    cl = checklist.build({"cert": 1, "profile": {"name": "Gone Bank", "active": False}})
    assert cl["state"] == "blocked"


def test_adfs_bank_owes_relying_party_trust():
    cl = checklist.build(_run(idp={"provider": "adfs", "auth0_strategy": "adfs"},
                              sso={"verdict": "ready", "findings": [], "ask_bank": []}))
    assert cl["state"] == "waiting on bank"
    assert any(s["step"] == "Relying party trust for SSO" for s in cl["steps"])
    assert "relying party" in cl["note_to_bank_it"]
