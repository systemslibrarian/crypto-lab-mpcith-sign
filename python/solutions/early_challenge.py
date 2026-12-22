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

    proof = []
    for hidden in info["hidden_parties"]:
        # Nobody knows a witness, so every party gets a random share and
        # computes its output honestly.
        shares = [[secrets.randbelow(q) for _ in range(2)] for _ in range(info["parties"])]
        outputs = [times(A, share, q) for share in shares]

        # The total is not b. This is how much is missing, row by row.
        total = add_up(outputs, q)
        missing = [(wanted - have) % q for wanted, have in zip(b, total)]

        # Add all of it to one output. That output is now false, so it must
        # belong to the party that the verifier will not open.
        corrupt = hidden
        outputs[corrupt] = add_up([outputs[corrupt], missing], q)

        proof.append(list(zip(shares, outputs)))
    return proof
