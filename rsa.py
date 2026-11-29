import math
import secrets
from hashlib import sha256
from hmac import compare_digest


PUBLIC_EXPONENT = 65537
SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
HASH_SIZE = 32


def is_probable_prime(number, rounds=40):
    if number < 2:
        return False

    for prime in SMALL_PRIMES:
        if number % prime == 0:
            return number == prime

    odd_part = number - 1
    power = 0
    while odd_part % 2 == 0:
        odd_part //= 2
        power += 1

    for _ in range(rounds):
        base = 2 + secrets.randbelow(number - 3)
        value = pow(base, odd_part, number)

        if value in (1, number - 1):
            continue

        for _ in range(power - 1):
            value = pow(value, 2, number)
            if value == number - 1:
                break
        else:
            return False

    return True


def generate_prime(bits):
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1

        if math.gcd(candidate - 1, PUBLIC_EXPONENT) != 1:
            continue

        if is_probable_prime(candidate):
            return candidate


def generate_keypair(bits=2048):
    if bits < 2048 or bits % 2 != 0:
        raise ValueError("Choose an even RSA key size of at least 2048 bits")

    p = generate_prime(bits // 2)

    while True:
        q = generate_prime(bits // 2)
        modulus = p * q
        if q != p and modulus.bit_length() == bits:
            break

    period = math.lcm(p - 1, q - 1)
    private_exponent = pow(PUBLIC_EXPONENT, -1, period)

    public_key = (modulus, PUBLIC_EXPONENT)
    private_key = (modulus, private_exponent)
    return public_key, private_key


def mgf1(seed, size):
    mask = bytearray()
    for counter in range((size + HASH_SIZE - 1) // HASH_SIZE):
        mask.extend(sha256(seed + counter.to_bytes(4, "big")).digest())
    return bytes(mask[:size])


def sign_pss(private_key, message):
    n, d = private_key
    if n.bit_length() < 2048:
        raise ValueError("RSA-PSS requires an RSA key of at least 2048 bits")

    em_bits = n.bit_length() - 1
    em_size = (em_bits + 7) // 8
    salt = secrets.token_bytes(HASH_SIZE)
    message_hash = sha256(message).digest()
    digest = sha256(bytes(8) + message_hash + salt).digest()

    data_block = bytes(em_size - 2 * HASH_SIZE - 2) + b"\x01" + salt
    mask = mgf1(digest, len(data_block))
    masked = bytearray(a ^ b for a, b in zip(data_block, mask))
    masked[0] &= 0xFF >> (8 * em_size - em_bits)

    encoded = bytes(masked) + digest + b"\xbc"
    signature = pow(int.from_bytes(encoded, "big"), d, n)
    return signature.to_bytes((n.bit_length() + 7) // 8, "big")


def verify_pss(public_key, message, signature):
    n, e = public_key
    key_size = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048 or len(signature) != key_size:
        return False

    signature_value = int.from_bytes(signature, "big")
    if signature_value >= n:
        return False

    em_bits = n.bit_length() - 1
    em_size = (em_bits + 7) // 8
    recovered = pow(signature_value, e, n)
    if recovered.bit_length() > em_size * 8:
        return False

    encoded = recovered.to_bytes(em_size, "big")
    if encoded[-1] != 0xBC:
        return False

    masked = encoded[:-(HASH_SIZE + 1)]
    digest = encoded[-(HASH_SIZE + 1):-1]
    first_byte_mask = 0xFF >> (8 * em_size - em_bits)
    if masked[0] & (0xFF ^ first_byte_mask):
        return False

    mask = mgf1(digest, len(masked))
    data_block = bytearray(a ^ b for a, b in zip(masked, mask))
    data_block[0] &= first_byte_mask
    expected_prefix = bytes(em_size - 2 * HASH_SIZE - 2) + b"\x01"
    if data_block[:-HASH_SIZE] != expected_prefix:
        return False

    salt = bytes(data_block[-HASH_SIZE:])
    message_hash = sha256(message).digest()
    expected_digest = sha256(bytes(8) + message_hash + salt).digest()
    return compare_digest(digest, expected_digest)


if __name__ == "__main__":
    signature = pow(123, 2753, 3233)
    recovered_hash = pow(signature, 17, 3233)
    assert signature == 2746
    assert recovered_hash == 123
    print("Appendix RSA check passed: signature = 2746, recovered hash = 123.")

    public_key, private_key = generate_keypair()
    n, e = public_key
    _, d = private_key
    assert n.bit_length() == 2048
    assert pow(pow(123, d, n), e, n) == 123
    print("Generated RSA-2048 key pair passed the arithmetic check.")

    transaction = b"Transfer 5000 EUR"
    signature = sign_pss(private_key, transaction)

    assert verify_pss(public_key, transaction, signature)
    print("RSA-PSS signature verified.")

    assert not verify_pss(public_key, b"Transfer 9000 EUR", signature)
    print("Modified transaction rejected.")