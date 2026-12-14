"""Provision one institution's SFTP drop with Pulumi.

Each institution gets its own stack: an SSH host key and a chrooted SFTP user
whose only login is the institution's public key, with an inbound folder the
bank writes to and an outbound folder it reads from. The stack runs on the
local Docker engine (atmoz/sftp), so the whole flow can be tested in CI with
no cloud account. Moving to a managed SFTP service changes the resources in
`_program`, not the rest of the onboarding run.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

import pulumi
import pulumi_docker as docker
import pulumi_tls as tls
from pulumi import automation as auto

IMAGE = "atmoz/sftp:alpine"
HARDEN = """#!/bin/sh
rm -f /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key.pub
grep -v -e ssh_host_rsa_key -e '^PasswordAuthentication' -e '^KbdInteractiveAuthentication' /etc/ssh/sshd_config > /tmp/sshd_config
{ echo 'PasswordAuthentication no'; echo 'KbdInteractiveAuthentication no'; cat /tmp/sshd_config; } > /etc/ssh/sshd_config
"""
PROJECT = "bank-onboarding"


@dataclass
class SftpEndpoint:
    stack: str
    host: str
    port: int
    username: str
    host_key_fingerprint: str
    host_public_key: str
    container: str

    def to_dict(self) -> dict:
        return asdict(self)


def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:32]


def username_for(cert: int) -> str:
    return f"fi{int(cert)}"


def _fingerprint_openssh(line: str) -> str:
    blob = base64.b64decode(line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _program(cert: int, bank_public_key: str, port: int):
    user = username_for(cert)

    def run() -> None:
        host_key = tls.PrivateKey("host-key", algorithm="ED25519")
        image = docker.RemoteImage("sftp-image", name=IMAGE, keep_locally=True)
        container = docker.Container(
            "sftp",
            name=f"sftp-{user}",
            image=image.image_id,
            command=[f"{user}::1001:1001:inbound,outbound"],
            ports=[docker.ContainerPortArgs(internal=22, external=port)],
            uploads=[
                # atmoz/sftp runs scripts in /etc/sftp.d before sshd starts: keep only the
                # recorded ED25519 host key and turn password and keyboard-interactive login off.
                docker.ContainerUploadArgs(file="/etc/sftp.d/harden.sh", executable=True, content=HARDEN),
                docker.ContainerUploadArgs(
                    file=f"/home/{user}/.ssh/keys/bank.pub", content=bank_public_key.strip() + "\n"
                ),
                docker.ContainerUploadArgs(
                    file="/etc/ssh/ssh_host_ed25519_key",
                    content=host_key.private_key_openssh,
                    executable=False,
                ),
                docker.ContainerUploadArgs(
                    file="/etc/ssh/ssh_host_ed25519_key.pub", content=host_key.public_key_openssh
                ),
            ],
            labels=[docker.ContainerLabelArgs(label="onboarding.fdic_cert", value=str(cert))],
            restart="unless-stopped",
            must_run=True,
        )
        pulumi.export("container", container.name)
        pulumi.export("username", user)
        pulumi.export("port", port)
        pulumi.export("host_public_key", host_key.public_key_openssh)

    return run


def _stack(cert: int, bank_public_key: str, port: int, state_dir: Path) -> auto.Stack:
    state_dir.mkdir(parents=True, exist_ok=True)
    if not os.environ.get("PULUMI_CONFIG_PASSPHRASE"):
        raise RuntimeError("Set PULUMI_CONFIG_PASSPHRASE: the stack state holds each bank's SFTP host private key.")
    ws = auto.LocalWorkspaceOptions(
        project_settings=auto.ProjectSettings(
            name=PROJECT, runtime="python", backend=auto.ProjectBackend(url=f"file://{state_dir}")
        ),
        env_vars={"PULUMI_CONFIG_PASSPHRASE": os.environ["PULUMI_CONFIG_PASSPHRASE"]},
    )
    return auto.create_or_select_stack(
        stack_name=f"fi-{int(cert)}",
        project_name=PROJECT,
        program=_program(cert, bank_public_key, port),
        opts=ws,
    )


def up(cert: int, bank_public_key: str, port: int, state_dir: Path) -> SftpEndpoint:
    stack = _stack(cert, bank_public_key, port, state_dir)
    res = stack.up(on_output=lambda _: None)
    o = {k: v.value for k, v in res.outputs.items()}
    return SftpEndpoint(
        stack=stack.name,
        host="127.0.0.1",
        port=int(o["port"]),
        username=o["username"],
        host_key_fingerprint=_fingerprint_openssh(o["host_public_key"]),
        host_public_key=o["host_public_key"].strip(),
        container=o["container"],
    )


def destroy(cert: int, state_dir: Path) -> None:
    stack = _stack(cert, "", 0, state_dir)
    stack.destroy(on_output=lambda _: None)
    stack.workspace.remove_stack(stack.name)
