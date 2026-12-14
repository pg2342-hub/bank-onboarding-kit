"""Provision a real SFTP drop with Pulumi on Docker and smoke-test it. Needs Docker and the Pulumi CLI."""

import os
import shutil
import subprocess

import pytest

from onboard import infra, pipeline, smoke

needs_docker = pytest.mark.skipif(
    shutil.which("docker") is None or shutil.which("pulumi") is None
    or subprocess.run(["docker", "info"], capture_output=True).returncode != 0,
    reason="Docker and Pulumi are needed for the end-to-end run",
)

os.environ.setdefault("PULUMI_CONFIG_PASSPHRASE", "test-only")

PROFILE = {"cert": 4122, "name": "1st Bank in Hominy", "city": "Hominy", "state": "OK", "assets_thousands": 43169,
           "domain": "1stbankhominy.com", "active": True, "tier": "community", "tier_label": "under $10B"}
IDP = {"domain": "1stbankhominy.com", "provider": "entra", "namespace": "Managed", "auth0_strategy": "waad"}


@needs_docker
def test_full_run_provisions_smoke_tests_and_tears_down(tmp_path):
    rec = pipeline.run(4122, state_dir=tmp_path, port=22501, profile=PROFILE, idp_guess=IDP)
    assert rec["smoke"]["passed"], rec["smoke"]
    assert len(rec["smoke"]["steps"]) == 7
    assert rec["torn_down"]
    assert rec["checklist"]["state"] == "waiting on bank"  # Entra app registration is still the bank's step
    out = subprocess.run(["docker", "ps", "-a", "--filter", "name=sftp-fi4122", "-q"], capture_output=True, text=True).stdout
    assert out.strip() == ""


@needs_docker
def test_wrong_host_key_fails_the_smoke_test(tmp_path):
    priv, pub = pipeline.new_keypair()
    ep = infra.up(35029, pub, 22502, tmp_path)
    try:
        res = smoke.run(ep.host, ep.port, ep.username, priv, "SHA256:not-the-recorded-key", ep.container)
        assert not res.passed and not res.steps[0].ok
    finally:
        infra.destroy(35029, tmp_path)


@needs_docker
def test_rejected_key_provisions_nothing(tmp_path):
    rec = pipeline.run(4122, state_dir=tmp_path, port=22503, profile=PROFILE, idp_guess=IDP,
                       ssh_key_text="-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----\n")
    assert "sftp" not in rec and rec["checklist"]["state"] == "blocked"
