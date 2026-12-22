import secrets

PARTIES = 4  # you may use 2, 4 or 8
ROUNDS = 1   # you may use 1, 2, 3 or 4


def times(A, x, q):
    """The matrix A times the vector x, mod q."""
    return [sum(a * value for a, value in zip(row, x)) % q for row in A]


def add_up(vectors, q):
    """Add vectors entry by entry, mod q."""
    return [sum(column) % q for column in zip(*vectors)]


def forge(oracle) -> list:
    info = oracle.info()
    A, b, q = info["A"], info["b"], info["q"]

    proof = []
    for round_number in range(ROUNDS):
        shares = [[secrets.randbelow(q) for _ in range(2)] for _ in range(PARTIES)]
        outputs = [times(A, share, q) for share in shares]
        print("the outputs add up to", add_up(outputs, q), "and b is", b)

        # TODO: use your idea from the first exercise. This time the verifier
        # chooses the hidden party after your program has returned its answer.

        proof.append(list(zip(shares, outputs)))
    return proof
