import json
from pathlib import Path

from rsa import PUBLIC_EXPONENT, generate_keypair, sign_pss, verify_pss


ROOT_NAME = "Legacy Bank Root CA"
SERVER_NAME = "legacy-bank.local"
CREDENTIALS = Path(__file__).resolve().with_name("pki_json")


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def read_public_key(values):
    if not isinstance(values, list) or len(values) != 2:
        raise ValueError("Invalid RSA public key")

    n, e = values
    if type(n) is not int or type(e) is not int:
        raise ValueError("Invalid RSA public key")
    if n <= 0 or n.bit_length() != 2048 or n % 2 == 0 or e != PUBLIC_EXPONENT:
        raise ValueError("Invalid RSA public key")
    return n, e


def issue_certificate(subject, public_key, ca_private):
    body = {
        "subject": subject,
        "issuer": ROOT_NAME,
        "public_key": list(public_key),
    }
    signature = sign_pss(ca_private, encode(body))
    return encode({"body": body, "signature": signature.hex()})


def read_certificate(certificate, expected_subject):
    try:
        document = json.loads(certificate)
        body = document["body"]
        signature = bytes.fromhex(document["signature"])
        if body["subject"] != expected_subject or body["issuer"] != ROOT_NAME:
            raise ValueError("Unexpected certificate identity")
        public_key = read_public_key(body["public_key"])
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("Invalid certificate or unexpected identity") from error

    return body, signature, public_key


def verify_server_certificate(server_certificate, trusted_root):
    root_body, root_signature, ca_public = read_certificate(trusted_root, ROOT_NAME)
    if not verify_pss(ca_public, encode(root_body), root_signature):
        raise ValueError("Invalid root certificate signature")

    body, signature, server_public = read_certificate(server_certificate, SERVER_NAME)
    if not verify_pss(ca_public, encode(body), signature):
        raise ValueError("Invalid server certificate signature")

    return server_public


def load_key(path, *, private=False):
    values = json.loads(path.read_bytes())
    if not private:
        return read_public_key(values)

    if not isinstance(values, list) or len(values) != 2:
        raise ValueError("Invalid RSA private key")
    n, d = values
    read_public_key([n, PUBLIC_EXPONENT])
    if type(d) is not int or not 1 < d < n:
        raise ValueError("Invalid RSA private exponent")
    return n, d


def provision():
    if CREDENTIALS.exists():
        raise SystemExit(f"Credentials already exist in {CREDENTIALS.name}/")

    print("Generating CA, server, and client RSA keys...", flush=True)
    ca_public, ca_private = generate_keypair()
    server_public, server_private = generate_keypair()
    client_public, client_private = generate_keypair()

    root = issue_certificate(ROOT_NAME, ca_public, ca_private)
    server_certificate = issue_certificate(SERVER_NAME, server_public, ca_private)

    if verify_server_certificate(server_certificate, root) != server_public:
        raise RuntimeError("Server certificate check failed")
    print("CA-signed server certificate verified.")

    CREDENTIALS.mkdir()
    client = CREDENTIALS / "client"
    server = CREDENTIALS / "server"
    truststore = server / "truststore"
    client.mkdir()
    truststore.mkdir(parents=True)

    (client / "ca_cert.json").write_bytes(root)
    (client / "client_key.json").write_bytes(encode(client_private))
    (server / "server_cert.json").write_bytes(server_certificate)
    (server / "server_key.json").write_bytes(encode(server_private))
    (truststore / "client_public.json").write_bytes(encode(client_public))
    print("Credentials created in pki_json/.")


if __name__ == "__main__":
    provision()