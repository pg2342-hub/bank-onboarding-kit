# bank-onboarding-kit

Onboard a bank in one command: FDIC profile, sign-in provider, a per-bank SFTP drop and keys built with Pulumi, an end-to-end smoke test, and the go-live checklist with the note for the bank's IT team.

[![ci](https://github.com/pg2342-hub/bank-onboarding-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/pg2342-hub/bank-onboarding-kit/actions/workflows/ci.yml)

**Demo page:** https://pranavgudise.dev/bank-onboarding-kit/

## What one run does

```
onboard run --cert 4122 --ssh-key bank_key.pub
```

1. **Profile.** FDIC BankFind: legal name, city, assets, website, active or not.
2. **Sign-in.** Microsoft's public sign-in discovery for the bank's domain (domain only, no account tried): Entra ID directly, or handed to AD FS, Okta, Duo or Ping. For AD FS the kit fetches the server's public metadata and checks it (`onboard/sso.py`): wrong-side metadata, federation aggregates, expired or expiring signing certificates, rollovers (it pins the certificate in service, not the newest), HTTPS, request signing. It drafts the Auth0 connection: an AD FS connection pointed at the metadata URL when there is one, otherwise SAML with the pinned certificate.
3. **Key.** The SFTP public key bank IT sent (`onboard/sshkey.py`): one-line OpenSSH, keys broken across lines, RFC 4716 and PEM blocks, short RSA, DSA, and private keys or PuTTY files sent by mistake (the run stops and asks the bank to rotate).
4. **SFTP drop.** A Pulumi stack per bank (`onboard/infra.py`): a fresh ED25519 host key, one chrooted user whose only login is the bank's key, password and keyboard-interactive login off, no RSA host key, `inbound/` and `outbound/`. It runs on local Docker, so CI needs no cloud account; a managed SFTP service only changes the resources in `_program`.
5. **Smoke test** from the bank's side (`onboard/smoke.py`): host key pinned to the recorded fingerprint, key login, inbound file arrives intact (sha256), outbound file readable, writes outside the folders refused, server offers public-key login only, other keys refused.
6. **Checklist** (`onboard/checklist.py`): every step with owner and status, plus the note to bank IT.

## Network run

`.github/workflows/network-run.yml` (run by hand) reads the public member roster of a bank-owned deposit network, profiles every member with the FDIC, checks sign-in for every active community bank, checks every AD FS metadata file it can reach, then onboards a sample of 30 community banks end to end and tears each drop down. Only aggregate counts (`data/summary.json`) and the sample runs keyed by FDIC certificate number (`runs/`) are committed: no bank names, tenant IDs or sign-in hostnames. Each run's SFTP key is a stand-in the kit generates, since banks' keys are private. The sign-in lookup checks a domain only; no account is tried.

## Run it yourself

Python 3.10+, Docker, and the Pulumi CLI. No cloud account.

```
pip install -e ".[dev]"
export PULUMI_CONFIG_PASSPHRASE=...   # the stack state holds each bank's SFTP host private key
python -m pytest -q          # unit tests plus a real Pulumi SFTP run on Docker
onboard run --cert 4122      # one bank, end to end
onboard check-key key.pub    # just the key check
onboard check-sso idp.xml    # just the metadata check
```

## Data

Public: the deposit network's member roster, FDIC BankFind, Microsoft sign-in discovery, and AD FS metadata the banks' servers publish. The demo page shows banks by FDIC certificate number. Synthetic: test fixtures and the checker examples.
