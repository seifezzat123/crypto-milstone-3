import socket

from dh import generate_keypair, shared_secret
from gcm import encrypt_gcm
from pki import CREDENTIALS, load_key, verify_server_certificate
from protocol import (
    HOST,
    PORT,
    TIMEOUT,
    VERSION,
    derive_session,
    handshake_message,
    pack_fields,
    receive_frame,
    send_frame,
    transaction_message,
    unpack_fields,
)
from rsa import sign_pss, verify_pss


def send_transaction(connection, payload, trusted_root, client_private_key):
    private_exponent, client_share = generate_keypair()
    print(f"[DHE] Generated fresh client DH public share: {client_share[:8].hex()}...")
    send_frame(connection, pack_fields(VERSION, client_share))

    server_share, certificate, server_signature = unpack_fields(
        receive_frame(connection), 3
    )

    server_public_key = verify_server_certificate(certificate, trusted_root)
    print("[PKI] Server certificate verified using the trusted CA root.")

    handshake = handshake_message(client_share, server_share, certificate)
    if not verify_pss(server_public_key, handshake, server_signature):
        raise ValueError("Invalid server handshake signature")

    print("[RSA-PSS] Server's DH handshake signature verified.")

    secret = shared_secret(private_exponent, server_share)
    key, nonce, aad = derive_session(secret, handshake)
    print("[DHE] Derived a fresh AES-256 session key after verification.")

    client_signature = sign_pss(
        client_private_key, transaction_message(aad, payload)
    )
    print("[RSA-PSS] Signed the transaction with the client's private key.")

    signed_transaction = pack_fields(payload, client_signature)
    ciphertext, tag = encrypt_gcm(key, nonce, signed_transaction, aad)
    print("[AES-256-GCM] Encrypted the signed transaction with associated data.")
    print(f"Ciphertext preview (hex): {ciphertext[:32].hex()}...")
    print(f"GCM authentication tag (hex): {tag.hex()}")

    send_frame(connection, pack_fields(ciphertext, tag))


def main():
    client_dir = CREDENTIALS / "client"
    trusted_root = (client_dir / "ca_cert.json").read_bytes()
    client_private_key = load_key(client_dir / "client_key.json", private=True)

    message = input("Enter your transaction message: ")
    if not message.strip():
        raise ValueError("Enter a transaction message")

    with socket.create_connection((HOST, PORT), timeout=TIMEOUT) as connection:
        send_transaction(
            connection, message.encode("utf-8"), trusted_root, client_private_key
        )

    print("Signed and encrypted transaction sent.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, EOFError) as error:
        raise SystemExit(f"Transaction failed: {error}") from None