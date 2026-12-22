import secrets


def times(A, x, q):
    """The matrix A times the vector x, mod q."""
    return [sum(a * value for a, value in zip(row, x)) % q for row in A]


def add_up(vectors, q):
    """Add vectors entry by entry, mod q."""
    return [sum(column) % q for column in zip(*vectors)]


def forge(oracle) -> list:
    info = oracle.info()
    A, b, q = info["A"], info["b"], info["q"]
    print("hidden party in each round:", info["hidden_parties"])

    proof = []
    for round_number in range(info["rounds"]):
        # Nobody knows a witness, so every party gets a random share.
        shares = [[secrets.randbelow(q) for _ in range(2)] for _ in range(info["parties"])]
        # Every party computes its output honestly.
        outputs = [times(A, share, q) for share in shares]
        print("the outputs add up to", add_up(outputs, q), "and b is", b)

        # TODO: the verifier refuses this round, because the total is not b.
        # Change something, so that the total is b and the verifier still finds no mistake.

        # One round is a list with one (share, output) pair for each party.
        proof.append(list(zip(shares, outputs)))
    return proof
