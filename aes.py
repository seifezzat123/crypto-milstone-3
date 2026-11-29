def gf_mul(a, b):
    result = 0

    for _ in range(8):
        if b & 1:
            result ^= a

        high_bit = a & 0x80
        a = (a << 1) & 0xFF
        if high_bit:
            a ^= 0x1B

        b >>= 1

    return result


def gf_pow(value, exponent):
    result = 1

    while exponent:
        if exponent & 1:
            result = gf_mul(result, value)

        value = gf_mul(value, value)
        exponent >>= 1

    return result


def rotate_left_byte(value, positions):
    return ((value << positions) | (value >> (8 - positions))) & 0xFF


def sbox_byte(value):
    inverse = gf_pow(value, 254) if value else 0

    return (
        inverse
        ^ rotate_left_byte(inverse, 1)
        ^ rotate_left_byte(inverse, 2)
        ^ rotate_left_byte(inverse, 3)
        ^ rotate_left_byte(inverse, 4)
        ^ 0x63
    )


SBOX = tuple(sbox_byte(value) for value in range(256))


def expand_key_256(key):
    """Expand a 32-byte AES-256 key into 15 round keys."""
    if len(key) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    words = [key[i:i + 4] for i in range(0, 32, 4)]
    rcon = 0x01

    for i in range(8, 60):
        temp = words[i - 1]

        if i % 8 == 0:
            rotated = temp[1:] + temp[:1]
            temp = bytes(SBOX[byte] for byte in rotated)
            temp = bytes([temp[0] ^ rcon]) + temp[1:]
            rcon = gf_mul(rcon, 0x02)
        elif i % 8 == 4:
            temp = bytes(SBOX[byte] for byte in temp)

        words.append(bytes(a ^ b for a, b in zip(words[i - 8], temp)))

    return [b"".join(words[i:i + 4]) for i in range(0, 60, 4)]


def shift_rows(state):
    # AES stores the state column by column.
    return [
        state[4 * ((column + row) % 4) + row]
        for column in range(4)
        for row in range(4)
    ]


def mix_columns(state):
    mixed = []

    for offset in range(0, 16, 4):
        a, b, c, d = state[offset:offset + 4]
        mixed.extend([
            gf_mul(a, 2) ^ gf_mul(b, 3) ^ c ^ d,
            a ^ gf_mul(b, 2) ^ gf_mul(c, 3) ^ d,
            a ^ b ^ gf_mul(c, 2) ^ gf_mul(d, 3),
            gf_mul(a, 3) ^ b ^ c ^ gf_mul(d, 2),
        ])

    return mixed


def add_round_key(state, round_key):
    return [value ^ key_byte for value, key_byte in zip(state, round_key)]


def encrypt_block(block, round_keys):
    if len(block) != 16:
        raise ValueError("AES requires a 16-byte block")

    state = add_round_key(block, round_keys[0])

    for round_number in range(1, 14):
        state = [SBOX[value] for value in state]
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[round_number])

    state = [SBOX[value] for value in state]
    state = shift_rows(state)
    state = add_round_key(state, round_keys[14])

    return bytes(state)


if __name__ == "__main__":
    assert gf_mul(0x57, 0x83) == 0xC1
    assert SBOX[0x00] == 0x63
    assert SBOX[0x53] == 0xED
    assert len(set(SBOX)) == 256
    print("AES field arithmetic and S-box checks passed.")

    round_keys = expand_key_256(bytes(range(32)))
    assert len(round_keys) == 15
    assert round_keys[2].hex() == "a573c29fa176c498a97fce93a572c09c"
    assert round_keys[3].hex() == "1651a8cd0244beda1a5da4c10640bade"
    assert round_keys[14].hex() == "24fc79ccbf0979e9371ac23c6d68de36"
    print("AES-256 key expansion checks passed.")

    plaintext = bytes.fromhex("00112233445566778899aabbccddeeff")
    ciphertext = encrypt_block(plaintext, round_keys)
    assert ciphertext.hex() == "8ea2b7ca516745bfeafc49904b496089", ciphertext.hex()
    print("AES-256 block encryption check passed.")
    print("Ciphertext:", ciphertext.hex())