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

        total = add_up(outputs, q)
        missing = [(wanted - have) % q for wanted, have in zip(b, total)]

        # The verifier chooses later, so this is a guess. No party is better
        # than another: each one stays hidden with chance 1 / PARTIES.
        corrupt = 0
        outputs[corrupt] = add_up([outputs[corrupt], missing], q)

        proof.append(list(zip(shares, outputs)))
    # The proof is accepted only when the guess was right in every round:
    # chance (1 / PARTIES) ** ROUNDS.
    return proof
