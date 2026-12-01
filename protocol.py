import socket
from hashlib import sha256


HOST = "127.0.0.1"
PORT = 5000
TIMEOUT = 15
MAX_FRAME = 65536
VERSION = b"LegacyBank-M3-v1"


def pack_fields(*fields):
    return b"".join(len(field).to_bytes(4, "big") + field for field in fields)


def unpack_fields(data, count):
    fields = []

    for _ in range(count):
        if len(data) < 4:
            raise ValueError("Missing field length")

        size = int.from_bytes(data[:4], "big")
        if size > len(data) - 4:
            raise ValueError("Truncated field")

        fields.append(data[4:4 + size])
        data = data[4 + size:]

    if data:
        raise ValueError("Unexpected data after the last field")

    return fields


def read_exact(connection, size):
    data = bytearray()

    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise EOFError("Connection closed before the message was complete")
        data.extend(chunk)

    return bytes(data)


def send_frame(connection, message):
    if not 0 < len(message) <= MAX_FRAME:
        raise ValueError("Invalid TCP frame length")
    connection.sendall(pack_fields(message))


def receive_frame(connection):
    size = int.from_bytes(read_exact(connection, 4), "big")
    if not 0 < size <= MAX_FRAME:
        raise ValueError("Invalid TCP frame length")
    return read_exact(connection, size)


def handshake_message(client_share, server_share, server_certificate):
    certificate_hash = sha256(server_certificate).digest()
    return pack_fields(
        VERSION, b"server handshake", client_share, server_share, certificate_hash
    )


def hmac_sha256(key, message):
    if len(key) > 64:
        key = sha256(key).digest()
    key = key.ljust(64, b"\x00")

    inner_pad = bytes(byte ^ 0x36 for byte in key)
    outer_pad = bytes(byte ^ 0x5C for byte in key)
    inner_hash = sha256(inner_pad + message).digest()
    return sha256(outer_pad + inner_hash).digest()


def derive_session(shared_secret, handshake):
    session_id = sha256(handshake).digest()
    extracted = hmac_sha256(session_id, shared_secret)
    info = pack_fields(VERSION, b"transaction key and nonce")

    key = hmac_sha256(extracted, info + b"\x01")
    nonce = hmac_sha256(extracted, key + info + b"\x02")[:12]
    aad = pack_fields(VERSION, b"transaction", session_id)
    return key, nonce, aad


def transaction_message(aad, payload):
    return pack_fields(b"client signature", aad, payload)


if __name__ == "__main__":
    expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    assert hmac_sha256(b"\x0b" * 20, b"Hi There").hex() == expected
    print("HMAC-SHA-256 test passed.")

    sender, receiver = socket.socketpair()
    with sender, receiver:
        send_frame(sender, pack_fields(b"transaction", b"signature"))
        assert unpack_fields(receive_frame(receiver), 2) == [
            b"transaction", b"signature"
        ]
    print("TCP framing test passed.")