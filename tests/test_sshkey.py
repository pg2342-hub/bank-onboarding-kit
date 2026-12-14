import base64
import textwrap

from cryptography.hazmat.primitives import serialization as ser

from onboard import sshkey
from tests.helpers import openssh_pub


def test_ed25519_accepted_as_sent():
    line, _ = openssh_pub()
    r = sshkey.check(line)
    assert r.verdict == "accept" and r.key_type == "ssh-ed25519"
    assert r.fingerprint.startswith("SHA256:")


def test_rsa_4096_accepted_and_2048_rejected():
    assert sshkey.check(openssh_pub("rsa", 4096)[0]).verdict == "accept"
    r = sshkey.check(openssh_pub("rsa", 2048)[0])
    assert r.verdict == "reject" and "2048" in r.ask_bank


def test_dsa_rejected():
    assert sshkey.check(openssh_pub("dsa")[0]).verdict == "reject"


def test_line_wrapped_by_email_client_is_rejoined():
    line, _ = openssh_pub("rsa", 3072)
    t, b64, comment = line.split(" ", 2)
    wrapped = t + " " + "\n".join(textwrap.wrap(b64, 70)) + " " + comment
    r = sshkey.check(wrapped)
    assert r.verdict == "converted"
    assert r.openssh_line.split()[1] == b64


def test_rfc4716_block_is_converted():
    line, _ = openssh_pub()
    b64 = line.split()[1]
    block = "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"rsa-key-20261201\"\n" + "\n".join(textwrap.wrap(b64, 64)) + "\n---- END SSH2 PUBLIC KEY ----\n"
    r = sshkey.check(block)
    assert r.verdict == "converted" and r.openssh_line.split()[1] == b64


def test_pem_public_key_is_converted():
    _, k = openssh_pub("rsa", 3072)
    pem = k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
    assert sshkey.check(pem).verdict == "converted"


def test_private_key_stops_the_run():
    _, k = openssh_pub()
    pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()).decode()
    r = sshkey.check(pem)
    assert r.verdict == "stop" and r.openssh_line == "" and "exposed" in r.ask_bank


def test_putty_ppk_stops_the_run():
    ppk = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: eddsa-key\nPublic-Lines: 2\nAAAA\nPrivate-Lines: 1\nAAAA\n"
    assert sshkey.check(ppk).verdict == "stop"


def test_garbage_and_empty_rejected():
    assert sshkey.check("").verdict == "reject"
    assert sshkey.check("ssh-ed25519 not-base64!!").verdict == "reject"
    assert sshkey.check("hello, attached is our key").verdict == "reject"


def test_public_block_followed_by_private_key_stops():
    _, k = openssh_pub("rsa", 3072)
    pem = k.public_key().public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
    priv = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    assert sshkey.check(pem + priv).verdict == "stop"


def test_two_keys_in_one_paste_rejected():
    a, _ = openssh_pub()
    b, _ = openssh_pub()
    assert sshkey.check(a + "\n" + b).verdict == "reject"


def test_wrapped_key_with_plain_word_comment():
    line, _ = openssh_pub("rsa", 3072)
    t, b64, _c = line.split(" ", 2)
    r = sshkey.check(t + " " + "\n".join(textwrap.wrap(b64, 70)) + " backup key 2026")
    assert r.verdict == "converted" and r.openssh_line.split()[1] == b64


def test_empty_ssh2_block_and_bom():
    assert sshkey.check("---- BEGIN SSH2 PUBLIC KEY ----\n---- END SSH2 PUBLIC KEY ----").verdict == "reject"
    line, _ = openssh_pub()
    assert sshkey.check("\ufeff" + line).verdict == "accept"
