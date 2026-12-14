"""End-to-end smoke test of one institution's SFTP drop, run from the bank's side.

Passes only if every step does: the server presents the host key the
onboarding run recorded, the bank's key logs in, a password does not, a file
written to inbound arrives intact on the platform side, a file the platform
puts in outbound can be read by the bank, and the bank cannot write outside
its two folders.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import subprocess
import time
from dataclasses import asdict, dataclass, field

import paramiko


@dataclass
class Step:
    name: str
    ok: bool
    detail: str


@dataclass
class SmokeResult:
    passed: bool
    steps: list[Step] = field(default_factory=list)
    seconds: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


class _PinnedHostKey(paramiko.MissingHostKeyPolicy):
    def __init__(self, expected: str):
        self.expected = expected
        self.seen = ""

    def missing_host_key(self, client, hostname, key):  # noqa: D401
        self.seen = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if self.seen != self.expected:
            raise paramiko.SSHException(f"host key {self.seen} does not match recorded {self.expected}")


def _connect(host, port, user, *, pkey=None, password=None, expected_fp="", tries=20):
    last = None
    for _ in range(tries):
        c = paramiko.SSHClient()
        policy = _PinnedHostKey(expected_fp)
        c.set_missing_host_key_policy(policy)
        try:
            c.connect(host, port=port, username=user, pkey=pkey, password=password,
                      look_for_keys=False, allow_agent=False, timeout=5, banner_timeout=5, auth_timeout=5)
            return c, policy
        except (paramiko.ssh_exception.NoValidConnectionsError, EOFError, ConnectionResetError, OSError) as e:
            last = e
            time.sleep(0.5)
        except paramiko.SSHException as e:
            if "Error reading SSH protocol banner" in str(e):
                last = e
                time.sleep(0.5)
                continue
            raise
    raise last  # type: ignore[misc]


def _docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def run(host: str, port: int, user: str, bank_private_key_pem: str, host_fp: str, container: str,
        wrong_private_key_pem: str | None = None) -> SmokeResult:
    t0 = time.time()
    res = SmokeResult(passed=False)

    def step(name: str, ok: bool, detail: str) -> bool:
        res.steps.append(Step(name, ok, detail))
        return ok

    key = paramiko.Ed25519Key.from_private_key(io.StringIO(bank_private_key_pem))

    # 1. Host key pinned, then the bank key logs in.
    try:
        client, policy = _connect(host, port, user, pkey=key, expected_fp=host_fp)
    except paramiko.AuthenticationException as e:
        step("host key matches the one recorded at provisioning", True, host_fp)
        step("bank key logs in", False, f"refused: {e}")
        res.seconds = round(time.time() - t0, 2)
        return res
    except Exception as e:  # noqa: BLE001  (host key mismatch, connection errors)
        step("host key matches the one recorded at provisioning", False, f"{type(e).__name__}: {e}")
        res.seconds = round(time.time() - t0, 2)
        return res
    step("host key matches the one recorded at provisioning", True, policy.seen or host_fp)
    step("bank key logs in", True, f"{user}@{host}:{port}")

    sftp = client.open_sftp()
    payload = os.urandom(64 * 1024)
    digest = hashlib.sha256(payload).hexdigest()
    name = f"smoke-{int(time.time())}.bin"

    # 2. Inbound file arrives intact on the platform side.
    sftp.putfo(io.BytesIO(payload), f"inbound/{name}")
    on_server = _docker("exec", container, "sha256sum", f"/home/{user}/inbound/{name}").split()[0]
    step("file written to inbound arrives intact on the platform side", on_server == digest,
         f"sha256 {digest[:12]}... bank side, {on_server[:12]}... platform side")

    # 3. Outbound file from the platform can be read by the bank.
    _docker("exec", container, "sh", "-c",
            f"echo 'statement for {user}' > /home/{user}/outbound/welcome.txt && chown 1001:1001 /home/{user}/outbound/welcome.txt")
    buf = io.BytesIO()
    sftp.getfo("outbound/welcome.txt", buf)
    step("file the platform puts in outbound can be read by the bank", buf.getvalue().strip() == f"statement for {user}".encode(),
         f"{len(buf.getvalue())} bytes read")

    # 4. Chroot: no writes outside inbound/outbound.
    try:
        sftp.putfo(io.BytesIO(b"x"), "escape.txt")
        step("bank cannot write outside its folders", False, "write to the chroot root succeeded")
    except (IOError, PermissionError) as e:
        step("bank cannot write outside its folders", True, f"refused ({type(e).__name__})")
    sftp.close()
    client.close()

    # 5. The server offers public-key login only (no password, no keyboard-interactive).
    try:
        t = paramiko.Transport((host, port))
        t.start_client(timeout=5)
        try:
            t.auth_none(user)
            offered = ["none"]
        except paramiko.BadAuthenticationType as e:
            offered = sorted(e.allowed_types)
        finally:
            t.close()
        step("server offers public-key login only", offered == ["publickey"], "offered: " + ", ".join(offered))
    except Exception as e:  # noqa: BLE001
        step("server offers public-key login only", False, f"{type(e).__name__}: {e}")

    # 6. A different key is refused.
    if wrong_private_key_pem:
        other = paramiko.Ed25519Key.from_private_key(io.StringIO(wrong_private_key_pem))
        try:
            c, _ = _connect(host, port, user, pkey=other, expected_fp=host_fp, tries=3)
            c.close()
            step("a key that is not on file is refused", False, "login succeeded")
        except paramiko.AuthenticationException:
            step("a key that is not on file is refused", True, "refused")

    res.passed = all(s.ok for s in res.steps)
    res.seconds = round(time.time() - t0, 2)
    return res
