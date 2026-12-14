import base64
import datetime as dt
import textwrap

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

TODAY = dt.date(2026, 12, 14)


def cert_b64(days_valid_from_today: int, bits: int = 2048, cn: str = "ADFS Signing - sts.examplebank.com", start_days_ago: int = 400) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime(2026, 12, 14, tzinfo=dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=start_days_ago))
         .not_valid_after(now + dt.timedelta(days=days_valid_from_today))
         .sign(key, hashes.SHA256()))
    return base64.b64encode(c.public_bytes(ser.Encoding.DER)).decode()


def idp_metadata(certs: list[str], entity="http://sts.examplebank.com/adfs/services/trust",
                 sso="https://sts.examplebank.com/adfs/ls/", binding="HTTP-POST", signed_requests=False) -> str:
    kds = "".join(
        f'<KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate>'
        f"</ds:X509Data></ds:KeyInfo></KeyDescriptor>" for c in certs)
    return textwrap.dedent(f"""\
        <EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity}">
          <IDPSSODescriptor WantAuthnRequestsSigned="{str(signed_requests).lower()}" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            {kds}
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:{binding}" Location="{sso}"/>
          </IDPSSODescriptor>
        </EntityDescriptor>""")


def openssh_pub(kind: str = "ed25519", bits: int = 0) -> tuple[str, object]:
    if kind == "ed25519":
        k = ed25519.Ed25519PrivateKey.generate()
    elif kind == "rsa":
        k = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    elif kind == "dsa":  # cryptography is dropping DSA; a fixed-shape line is enough for the check
        return "ssh-dss AAAAB3NzaC1kc3MAAACBAP1 it-admin@examplebank", None
    line = k.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH).decode()
    return line + " it-admin@examplebank", k
