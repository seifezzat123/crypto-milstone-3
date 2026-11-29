from hmac import compare_digest

from aes import encrypt_block, expand_key_256


BLOCK_SIZE = 16
TAG_SIZE = 16
REDUCTION = 0xE1000000000000000000000000000000


def xor_bytes(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def ghash_multiply(x, y):
    """Multiply two 128-bit values in the field used by GHASH."""
    result = 0

    for bit in range(127, -1, -1):
        if (x >> bit) & 1:
            result ^= y

        low_bit = y & 1
        y >>= 1
        if low_bit:
            y ^= REDUCTION

    return result


def ghash(hash_key, aad, ciphertext):
    accumulator = 0
    for data in (aad, ciphertext):
        for offset in range(0, len(data), BLOCK_SIZE):
            block = data[offset:offset + BLOCK_SIZE].ljust(BLOCK_SIZE, b"\x00")
            value = int.from_bytes(block, "big")
            accumulator = ghash_multiply(accumulator ^ value, hash_key)

    aad_bits = (len(aad) * 8).to_bytes(8, "big")
    ciphertext_bits = (len(ciphertext) * 8).to_bytes(8, "big")
    lengths = int.from_bytes(aad_bits + ciphertext_bits, "big")
    return ghash_multiply(accumulator ^ lengths, hash_key).to_bytes(
        BLOCK_SIZE, "big"
    )


def counter_crypt(data, round_keys, nonce):
    if len(data) > ((1 << 32) - 2) * BLOCK_SIZE:
        raise ValueError("Message is too long for one GCM nonce")

    output = bytearray()

    for counter, offset in enumerate(range(0, len(data), BLOCK_SIZE), start=2):
        counter_block = nonce + counter.to_bytes(4, "big")
        keystream = encrypt_block(counter_block, round_keys)
        chunk = data[offset:offset + BLOCK_SIZE]
        output.extend(xor_bytes(chunk, keystream))

    return bytes(output)


def authentication_tag(round_keys, nonce, aad, ciphertext):
    hash_key = int.from_bytes(encrypt_block(bytes(BLOCK_SIZE), round_keys), "big")
    tag_mask = encrypt_block(nonce + b"\x00\x00\x00\x01", round_keys)
    return xor_bytes(tag_mask, ghash(hash_key, aad, ciphertext))


def encrypt_gcm(key, nonce, plaintext, aad=b""):
    if len(nonce) != 12:
        raise ValueError("GCM requires a 12-byte nonce in this implementation")

    round_keys = expand_key_256(key)
    ciphertext = counter_crypt(plaintext, round_keys, nonce)
    tag = authentication_tag(round_keys, nonce, aad, ciphertext)
    return ciphertext, tag


def decrypt_gcm(key, nonce, ciphertext, tag, aad=b""):
    if len(nonce) != 12:
        raise ValueError("GCM requires a 12-byte nonce in this implementation")
    if len(tag) != TAG_SIZE:
        raise ValueError("GCM requires a 16-byte tag")

    round_keys = expand_key_256(key)
    expected = authentication_tag(round_keys, nonce, aad, ciphertext)
    if not compare_digest(tag, expected):
        raise ValueError("GCM authentication failed")

    return counter_crypt(ciphertext, round_keys, nonce)


if __name__ == "__main__":
    key = bytes(32)
    nonce = bytes(12)
    plaintext = bytes(16)

    ciphertext, tag = encrypt_gcm(key, nonce, plaintext)

    assert ciphertext.hex() == "cea7403d4d606b6e074ec5d3baf39d18"
    assert tag.hex() == "d0d1c8a799996bf0265b98b5d48ab919"
    assert decrypt_gcm(key, nonce, ciphertext, tag) == plaintext
    print("AES-256-GCM test vector passed.")

    modified = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    try:
        decrypt_gcm(key, nonce, modified, tag)
    except ValueError as error:
        print("Modified ciphertext rejected:", error)
    else:
        raise AssertionError("Modified ciphertext was accepted")