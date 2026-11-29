from hashlib import sha256

from rsa import sign_pss


ROOT_NAME = "Legacy Bank Coursework Root CA"
SERVER_NAME = "legacy-bank.local"


def der(tag, content):
    size = len(content)
    if size < 128:
        length = bytes([size])
    else:
        encoded_size = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(encoded_size)]) + encoded_size
    return bytes([tag]) + length + content


def sequence(*fields):
    return der(0x30, b"".join(fields))


def der_integer(number):
    encoded = number.to_bytes(max(1, (number.bit_length() + 7) // 8), "big")
    if encoded[0] & 0x80:
        encoded = b"\x00" + encoded
    return der(0x02, encoded)


def oid(dotted):
    """Encode a dotted identifier used for an algorithm or extension."""
    first, second, *rest = map(int, dotted.split("."))
    content = bytearray()

    for value in (40 * first + second, *rest):
        octets = [value & 0x7F]
        while value >= 128:
            value >>= 7
            octets.append(0x80 | (value & 0x7F))
        content.extend(reversed(octets))

    return der(0x06, bytes(content))


def bit_string(data, unused=0):
    return der(0x03, bytes([unused]) + data)


SHA256_ID = sequence(oid("2.16.840.1.101.3.4.2.1"), der(0x05, b""))
RSA_ID = sequence(oid("1.2.840.113549.1.1.1"), der(0x05, b""))
PSS_ID = sequence(
    oid("1.2.840.113549.1.1.10"),
    sequence(
        der(0xA0, SHA256_ID),
        der(0xA1, sequence(oid("1.2.840.113549.1.1.8"), SHA256_ID)),
        der(0xA2, der_integer(32)),
    ),
)


def common_name(name):
    attribute = sequence(oid("2.5.4.3"), der(0x0C, name.encode("utf-8")))
    return sequence(der(0x31, attribute))


def utc_time(value):
    if value.utcoffset() is None or value.utcoffset().total_seconds() != 0:
        raise ValueError("Certificate times must be in UTC")
    if not 1950 <= value.year <= 2049:
        raise ValueError("Certificate year is outside the UTCTime range")
    return der(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def rsa_public_der(public_key):
    n, e = public_key
    return sequence(der_integer(n), der_integer(e))


def key_identifier(public_key):
    return sha256(rsa_public_der(public_key)).digest()[:20]


def extension(identifier, value, *, critical=False):
    flag = der(0x01, b"\xff") if critical else b""
    return sequence(oid(identifier), flag, der(0x04, value))


def certificate_body(public_key, ca_public_key, serial, start, end, *, is_ca):
    subject = ROOT_NAME if is_ca else SERVER_NAME
    extensions = [
        extension("2.5.29.14", der(0x04, key_identifier(public_key))),
    ]

    if is_ca:
        extensions.extend([
            extension(
                "2.5.29.19",
                sequence(der(0x01, b"\xff"), der_integer(0)),
                critical=True,
            ),
            extension("2.5.29.15", bit_string(b"\x04", unused=2), critical=True),
        ])
    else:
        extensions.extend([
            extension("2.5.29.19", sequence(), critical=True),
            extension("2.5.29.15", bit_string(b"\x80", unused=7), critical=True),
            extension("2.5.29.17", sequence(der(0x82, SERVER_NAME.encode("ascii")))),
            extension("2.5.29.37", sequence(oid("1.3.6.1.5.5.7.3.1"))),
            extension("2.5.29.35", sequence(der(0x80, key_identifier(ca_public_key)))),
        ])

    return sequence(
        der(0xA0, der_integer(2)),
        der_integer(serial),
        PSS_ID,
        common_name(ROOT_NAME),
        sequence(utc_time(start), utc_time(end)),
        common_name(subject),
        sequence(RSA_ID, bit_string(rsa_public_der(public_key))),
        der(0xA3, sequence(*extensions)),
    )


def issue_certificate(
    public_key, ca_public_key, ca_private_key, serial, start, end, *, is_ca
):
    body = certificate_body(
        public_key, ca_public_key, serial, start, end, is_ca=is_ca
    )
    signature = sign_pss(ca_private_key, body)
    return sequence(body, PSS_ID, bit_string(signature))


if __name__ == "__main__":
    assert der_integer(128).hex() == "02020080"
    assert der(0x04, bytes(128))[:3].hex() == "048180"
    assert oid("1.2.840.113549.1.1.10").hex() == "06092a864886f70d01010a"
    print("X.509 DER encoding checks passed.")