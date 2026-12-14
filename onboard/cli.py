"""onboard: command line for the onboarding kit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import checklist, pipeline, roster, sshkey, sso


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="onboard")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="onboard one institution end to end")
    r.add_argument("--cert", type=int, required=True, help="FDIC certificate number")
    r.add_argument("--ssh-key", type=Path, help="the bank's SFTP public key as they sent it (default: a stand-in test key)")
    r.add_argument("--idp-metadata", type=Path, help="the bank's SAML IdP metadata XML")
    r.add_argument("--port", type=int, default=2222)
    r.add_argument("--state", type=Path, default=Path(".pulumi-state"))
    r.add_argument("--keep", action="store_true", help="leave the SFTP drop running")
    r.add_argument("--out", type=Path, default=Path("runs"))

    k = sub.add_parser("check-key", help="check an SSH public key submission")
    k.add_argument("file", type=Path)

    m = sub.add_parser("check-sso", help="check SAML IdP metadata")
    m.add_argument("file", type=Path)
    m.add_argument("--name", default="")
    m.add_argument("--domain", default="")

    rs = sub.add_parser("roster", help="download the network member roster")
    rs.add_argument("--out", type=Path, default=Path("data/roster.csv"))

    sv = sub.add_parser("survey", help="FDIC profiles and identity providers for every roster member")
    sv.add_argument("--roster", type=Path, default=Path("data/roster.csv"))
    sv.add_argument("--out", type=Path, default=Path("data/survey.json"))

    a = ap.parse_args(argv)
    if a.cmd == "run":
        rec = pipeline.run(
            a.cert, state_dir=a.state.resolve(), port=a.port,
            ssh_key_text=a.ssh_key.read_text() if a.ssh_key else None,
            metadata_xml=a.idp_metadata.read_text() if a.idp_metadata else None, keep=a.keep,
        )
        a.out.mkdir(parents=True, exist_ok=True)
        (a.out / f"{a.cert}.json").write_text(json.dumps(rec, indent=1))
        (a.out / f"{a.cert}.md").write_text(checklist.to_markdown(rec, rec["checklist"]))
        print(checklist.to_markdown(rec, rec["checklist"]))
        return 0 if rec["checklist"]["state"] != "blocked" else 1
    if a.cmd == "check-key":
        print(json.dumps(sshkey.check(a.file.read_text()).to_dict(), indent=1))
        return 0
    if a.cmd == "check-sso":
        print(json.dumps(sso.check(a.file.read_text(), a.name, a.domain).to_dict(), indent=1))
        return 0
    if a.cmd == "roster":
        rows, as_of = roster.fetch()
        roster.save(rows, a.out)
        print(f"{len(rows)} members (roster as of {as_of or 'unknown'}) -> {a.out}")
        return 0
    if a.cmd == "survey":
        res = pipeline.survey(roster.load(a.roster), a.out)
        print(f"{len(res['members'])} members surveyed -> {a.out}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
