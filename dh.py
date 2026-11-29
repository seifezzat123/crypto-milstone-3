import secrets

P = int("".join("""
    FFFFFFFF FFFFFFFF ADF85458 A2BB4A9A AFDC5620 273D3CF1
    D8B9C583 CE2D3695 A9E13641 146433FB CC939DCE 249B3EF9
    7D2FE363 630C75D8 F681B202 AEC4617A D3DF1ED5 D5FD6561
    2433F51F 5F066ED0 85636555 3DED1AF3 B557135E 7F57C935
    984F0C70 E0E68B77 E2A689DA F3EFE872 1DF158A1 36ADE735
    30ACCA4F 483A797A BC0AB182 B324FB61 D108A94B B2C8E3FB
    B96ADAB7 60D7F468 1D4F42A3 DE394DF4 AE56EDE7 6372BB19
    0B07A7C8 EE0A6D70 9E02FCE1 CDF7E2EC C03404CD 28342F61
    9172FE9C E98583FF 8E4F1232 EEF28183 C3FE3B1B 4C6FAD73
    3BB5FCBC 2EC22005 C58EF183 7D1683B2 C6F34A26 C1B2EFFA
    886B4238 61285C97 FFFFFFFF FFFFFFFF
""".split()), 16)

G = 2
Q = (P - 1) // 2
SHARE_SIZE = 256


def generate_keypair():
    private_exponent = 2 + secrets.randbelow(Q - 2)
    public_value = pow(G, private_exponent, P)
    return private_exponent, public_value.to_bytes(SHARE_SIZE, "big")


def shared_secret(private_exponent, peer_share):
    if len(peer_share) != SHARE_SIZE:
        raise ValueError("DH public share must be 256 bytes")

    peer_value = int.from_bytes(peer_share, "big")
    if not 1 < peer_value < P - 1 or pow(peer_value, Q, P) != 1:
        raise ValueError("Invalid DH public share")

    secret = pow(peer_value, private_exponent, P)
    return secret.to_bytes(SHARE_SIZE, "big")


if __name__ == "__main__":
    alice_public = pow(5, 6, 23)
    bob_public = pow(5, 15, 23)
    alice_secret = pow(bob_public, 6, 23)
    bob_secret = pow(alice_public, 15, 23)

    assert (alice_public, bob_public) == (8, 19)
    assert alice_secret == bob_secret == 2
    print("Appendix DH check passed: A = 8, B = 19, shared secret = 2.")
    assert P.bit_length() == 2048
    alice_private, alice_share = generate_keypair()
    bob_private, bob_share = generate_keypair()

    assert shared_secret(alice_private, bob_share) == shared_secret(
        bob_private, alice_share
    )
    print("Ephemeral ffdhe2048 exchange passed.")

    try:
        shared_secret(alice_private, (1).to_bytes(SHARE_SIZE, "big"))
    except ValueError as error:
        print("Invalid public share rejected:", error)
    else:
        raise AssertionError("Invalid public share was accepted")