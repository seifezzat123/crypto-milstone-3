import socket

from dh import generate_keypair, shared_secret
from gcm import decrypt_gcm
from pki import CREDENTIALS, load_key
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


def handle_client(connection, certificate, server_private_key, client_public_key):
    version, client_share = unpack_fields(receive_frame(connection), 2)
    if version != VERSION:
        raise ValueError("Unsupported protocol version")

    private_exponent, server_share = generate_keypair()
    secret = shared_secret(private_exponent, client_share)
    print(f"[DHE] Generated fresh server DH public share: {server_share[:8].hex()}...")

    handshake = handshake_message(client_share, server_share, certificate)
    server_signature = sign_pss(server_private_key, handshake)
    send_frame(connection, pack_fields(server_share, certificate, server_signature))
    print("[RSA-PSS] Sent the signed DH handshake and server certificate.")

    key, nonce, aad = derive_session(secret, handshake)
    ciphertext, tag = unpack_fields(receive_frame(connection), 2)
    signed_transaction = decrypt_gcm(key, nonce, ciphertext, tag, aad)
    print("[AES-256-GCM] Authentication tag verified and transaction decrypted.")

    payload, client_signature = unpack_fields(signed_transaction, 2)
    if not verify_pss(
        client_public_key, transaction_message(aad, payload), client_signature
    ):
        raise ValueError("Invalid client transaction signature")

    transaction = payload.decode("utf-8")
    print("[RSA-PSS] Client signature verified using the local truststore.")
    print("Accepted transaction:", transaction)


def main():
    server_dir = CREDENTIALS / "server"
    certificate = (server_dir / "server_cert.json").read_bytes()
    server_private_key = load_key(server_dir / "server_key.json", private=True)
    client_public_key = load_key(server_dir / "truststore" / "client_public.json")

    with socket.create_server((HOST, PORT)) as listener:
        print(f"Legacy Bank Server listening on {HOST}:{PORT}", flush=True)

        while True:
            connection, _ = listener.accept()
            with connection:
                connection.settimeout(TIMEOUT)
                try:
                    handle_client(
                        connection, certificate, server_private_key, client_public_key
                    )
                except (ValueError, OSError, EOFError) as error:
                    print("Connection rejected:", error, flush=True)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nServer stopped.")