"""Check the SSH public key a bank's IT team sends for their SFTP user.

Bank IT teams send keys in many shapes: one-line OpenSSH keys, RFC 4716 blocks
copied out of a Windows tool, PuTTY .ppk files, keys broken across lines by an
email client, and now and then the private key itself. This module turns any of
those into one accepted OpenSSH line, or says exactly what to ask the bank for.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import asdict, dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

MIN_RSA_BITS = 3072
ALLOWED = "ssh-ed25519, ecdsa-sha2-nistp256/384/521, or ssh-rsa of 3072 bits or more"

PRIVATE_MARKERS = (
    "PRIVATE KEY-----",
    "PuTTY-User-Key-File",  # a .ppk holds the private key as well
)


@dataclass
class KeyCheck:
    verdict: str  # accept | converted | reject | stop
    key_type: str = ""
    bits: int = 0
    fingerprint: str = ""
    openssh_line: str = ""
    findings: list[str] = field(default_factory=list)
    ask_bank: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _fingerprint(blob: bytes) -> str:
    digest = hashlib.sha256(blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def _from_rfc4716(text: str) -> tuple[str | None, str | None]:
    """RFC 4716 ('---- BEGIN SSH2 PUBLIC KEY ----') to 'type base64'."""
    lines = [l.strip() for l in text.strip().splitlines()]
    try:
        start = next(i for i, l in enumerate(lines) if l.startswith("---- BEGIN SSH2 PUBLIC KEY"))
        end = next(i for i, l in enumerate(lines) if l.startswith("---- END SSH2 PUBLIC KEY"))
    except StopIteration:
        return None, None
    body, comment, cont = [], None, False
    for l in lines[start + 1 : end]:
        if cont or re.match(r"^[A-Za-z-]+:", l):
            if l.lower().startswith("comment:"):
                comment = l.split(":", 1)[1].strip().strip('"')
            cont = l.endswith("\\")
            continue
        body.append(l)
    b64 = "".join(body)
    try:
        blob = base64.b64decode(b64, validate=True)
        ktype = blob[4 : 4 + int.from_bytes(blob[:4], "big")].decode()
    except Exception:
        return None, None
    return f"{ktype} {b64}", comment


def _rejoin_wrapped(text: str) -> str | None:
    """An OpenSSH key an email client broke across lines."""
    m = re.match(r"^\s*(ssh-[a-z0-9-]+|ecdsa-sha2-nistp\d+)\s+(.*)$", text, re.S)
    if not m:
        return None
    rest = m.group(2).strip().split()
    if not rest:
        return None
    # Base64 chunks are everything up to the first token that cannot be base64.
    chunks, comment = [], []
    for tok in rest:
        if not comment and re.fullmatch(r"[A-Za-z0-9+/=]+", tok):
            chunks.append(tok)
        else:
            comment.append(tok)
    line = f"{m.group(1)} {''.join(chunks)}"
    if comment:
        line += " " + " ".join(comment)
    return line


def check(submission: str) -> KeyCheck:
    text = submission.replace("\r\n", "\n").strip()
    if not text:
        return KeyCheck("reject", findings=["Empty submission."], ask_bank="Please send the SFTP public key.")

    # 1. A private key must never be used, and the bank should make a new one.
    if any(m in text for m in PRIVATE_MARKERS) and "PUBLIC KEY" not in text.split("\n", 1)[0]:
        if "PuTTY-User-Key-File" in text:
            what = "a PuTTY .ppk file, which contains the private key"
        else:
            what = "a private key"
        return KeyCheck(
            "stop",
            findings=[f"The submission is {what}. It was not stored or used."],
            ask_bank=(
                "The file you sent contains your private key. Please treat that key as exposed, "
                "generate a new key pair, and send only the public half (the line that starts "
                "with ssh-ed25519 or ssh-rsa)."
            ),
        )

    findings: list[str] = []
    line = None
    if text.startswith("---- BEGIN SSH2 PUBLIC KEY"):
        line, comment = _from_rfc4716(text)
        if line is None:
            return KeyCheck("reject", findings=["RFC 4716 block could not be decoded."],
                            ask_bank="The key block looks damaged in transit. Please attach the .pub file instead of pasting it.")
        if comment:
            line += f" {comment}"
        findings.append("Converted from RFC 4716 (SSH2) format to one OpenSSH line.")
    elif text.startswith("-----BEGIN PUBLIC KEY-----") or text.startswith("-----BEGIN RSA PUBLIC KEY-----"):
        try:
            pub = serialization.load_pem_public_key(text.encode())
        except Exception:
            return KeyCheck("reject", findings=["PEM public key could not be read."],
                            ask_bank="Please send the key in OpenSSH format (ssh-keygen -y, or the .pub file).")
        line = pub.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        findings.append("Converted from PEM to one OpenSSH line.")
    else:
        if "\n" in text:
            line = _rejoin_wrapped(text)
            if line:
                findings.append("Rejoined a key that was broken across lines.")
        else:
            line = text

    if not line:
        return KeyCheck("reject", findings=["Not a recognizable SSH public key."],
                        ask_bank="Please send the public key file (it ends in .pub and starts with ssh-ed25519 or ssh-rsa).")

    if line.split()[0] == "ssh-dss":
        return KeyCheck("reject", "ssh-dss", 1024, "", "", findings + ["DSA keys are disabled in current OpenSSH."],
                        ask_bank=f"DSA keys are no longer accepted. Please generate a new key ({ALLOWED}).")
    try:
        pub = serialization.load_ssh_public_key(line.split()[0].encode() + b" " + line.split()[1].encode())
    except Exception as e:  # noqa: BLE001
        return KeyCheck("reject", findings=[f"Key did not parse: {type(e).__name__}."],
                        ask_bank="The key did not decode. Please attach the .pub file instead of pasting it.")

    parts = line.split()
    blob = base64.b64decode(parts[1])
    fp = _fingerprint(blob)
    if isinstance(pub, ed25519.Ed25519PublicKey):
        ktype, bits = "ssh-ed25519", 256
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        ktype, bits = parts[0], pub.curve.key_size
    elif isinstance(pub, rsa.RSAPublicKey):
        ktype, bits = "ssh-rsa", pub.key_size
    else:
        return KeyCheck("reject", parts[0], 0, fp, "", findings + ["Unsupported key type."],
                        ask_bank=f"Please send a key of type {ALLOWED}.")

    if ktype == "ssh-rsa" and bits < MIN_RSA_BITS:
        return KeyCheck("reject", ktype, bits, fp, "",
                        findings + [f"RSA key is {bits} bits; the minimum is {MIN_RSA_BITS}."],
                        ask_bank=f"Your RSA key is {bits} bits. Please generate a new one with ssh-keygen -t ed25519 (or RSA 3072+).")

    clean = " ".join(parts[:2] + parts[2:3])
    verdict = "converted" if findings else "accept"
    return KeyCheck(verdict, ktype, bits, fp, clean, findings or ["OpenSSH public key, accepted as sent."])
