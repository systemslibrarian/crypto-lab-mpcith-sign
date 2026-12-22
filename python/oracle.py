"""The cheating prover game: get a false claim past the verifier of an MPC-in-the-Head proof.

The claim is A·x = b (mod 251). Every game makes a new claim that no x satisfies, so an honest
proof is impossible. Your program returns the share and the output of every party in every round.
The game commits to them, the verifier leaves one party of each round hidden, and it checks
all others.

This file is a separate Python version of the game on the page. It uses only the Python standard
library.
"""

import hashlib
import secrets
from collections import namedtuple

EXERCISES = ("early-challenge", "late-challenge")
ROWS, COLUMNS, Q = 3, 2, 251
INFO_LIMIT = 8
EARLY_PARTIES, EARLY_ROUNDS = 4, 3
PARTY_CHOICES = (2, 4, 8)
MAX_ROUNDS = 4

Claim = namedtuple("Claim", "A b")
Party = namedtuple("Party", "share output")
Transcript = namedtuple("Transcript", "salts commitments roots message challenge hidden")
Result = namedtuple("Result", "won title detail")


def sha256(data):
    return hashlib.sha256(data).digest()


def times(A, x):
    """The matrix A times the vector x, mod 251."""
    return [sum(a * value for a, value in zip(row, x)) % Q for row in A]


def add_up(vectors):
    """Add vectors entry by entry, mod 251."""
    return [sum(column) % Q for column in zip(*vectors)]


def has_no_witness(claim):
    """True when no x satisfies A·x = b, because w·A = 0 and w·b is not 0 for the vector w below."""
    (a, b), (c, d), (e, f) = claim.A
    w = ((c * f - d * e) % Q, (e * b - a * f) % Q, (a * d - b * c) % Q)
    return sum(left * right for left, right in zip(w, claim.b)) % Q != 0


def false_claim():
    """A random claim that has no witness."""
    while True:
        claim = Claim([[secrets.randbelow(Q) for _ in range(COLUMNS)] for _ in range(ROWS)],
                      [secrets.randbelow(Q) for _ in range(ROWS)])
        if has_no_witness(claim):
            return claim


# ---- Commitments and the Merkle tree --------------------------------------------------------


def commit(salt, party):
    return sha256(salt + bytes(party.share) + bytes(party.output))


def merkle_layers(leaves):
    """All layers of the tree, from the commitments up to the root. There are 2, 4 or 8 leaves."""
    layers = [leaves]
    while len(layers[-1]) > 1:
        below = layers[-1]
        layers.append([sha256(below[i] + below[i + 1]) for i in range(0, len(below), 2)])
    return layers


def merkle_path(leaves, index):
    """The neighbours that connect one commitment with the root."""
    return [layer[(index >> level) ^ 1] for level, layer in enumerate(merkle_layers(leaves)[:-1])]


def follow_path(leaf, index, path):
    for neighbour in path:
        leaf = sha256(neighbour + leaf if index & 1 else leaf + neighbour)
        index >>= 1
    return leaf


# ---- The proof and the verifier -------------------------------------------------------------


def commit_and_challenge(proof, announced=None, salts=None, message=None):
    """Commit to the proof first. Only then draw the message that decides the hidden parties."""
    salts = salts or [[secrets.token_bytes(16) for _ in parties] for parties in proof]
    commitments = [[commit(salt, party) for salt, party in zip(row, parties)] for row, parties in zip(salts, proof)]
    roots = [merkle_layers(leaves)[-1][0] for leaves in commitments]
    while True:
        drawn = message or secrets.token_bytes(16)
        challenge = sha256(drawn + b"".join(roots))
        hidden = [challenge[number] % len(parties) for number, parties in enumerate(proof)]
        # A verifier that has announced its choice repeats this until the hash gives that choice.
        if announced is None or hidden == list(announced):
            return Transcript(salts, commitments, roots, drawn, challenge, hidden)


def refusal(proof, claim, transcript):
    """Check all opened parties. Return the first reason to refuse, or None."""
    for number, parties in enumerate(proof):
        for index, party in enumerate(parties):
            if index == transcript.hidden[number]:
                continue
            place = f"in round {number + 1}, party {index}"
            if times(claim.A, party.share) != party.output:
                return f"Local MPC output mismatch {place}"
            leaf = commit(transcript.salts[number][index], party)
            path = merkle_path(transcript.commitments[number], index)
            if follow_path(leaf, index, path) != transcript.roots[number]:
                return f"Merkle proof failed {place}"
    return None


def judge(proof, claim, announced=None, salts=None, message=None):
    """Play the verifier for one proof and name the first thing that went wrong."""
    transcript = commit_and_challenge(proof, announced, salts, message)
    for number, parties in enumerate(proof, 1):
        total = add_up(party.output for party in parties)
        if total != claim.b:
            return Result(False, "The outputs do not add up to b",
                          f"In round {number} the outputs of all parties add up to {total}, but b is {claim.b}. "
                          "The verifier checks this total first, so it refused the proof.")
    names = ", ".join(f"party {party} in round {number}" for number, party in enumerate(transcript.hidden, 1))
    hidden = f"Hidden: {names}. All other parties were opened."
    reason = refusal(proof, claim, transcript)
    if reason:
        return Result(False, "The verifier opened a false output",
                      f"{hidden} The verifier refused the proof and gave this reason: {reason}. The output of that party is not A·share.")
    return Result(True, "The verifier accepted a false claim",
                  f"{hidden} The verifier found no mistake in them. But no x satisfies A·x = b.")


# ---- Reading an answer ----------------------------------------------------------------------


def is_list(value):
    return isinstance(value, (list, tuple))


def read_numbers(raw, count, where):
    if not is_list(raw) or len(raw) != count:
        raise TypeError(f"{where} must be a list of {count} whole numbers.")
    for value in raw:
        # The page receives 5.0 as the whole number 5, so the kit accepts it too.
        whole = type(value) is int or type(value) is float and value.is_integer()
        if not whole or not 0 <= value < Q:
            raise ValueError(f"{where} must contain whole numbers from 0 to {Q - 1} only. Add % q to your arithmetic.")
    return [int(value) for value in raw]


def read_proof(raw, exercise):
    """Check the shape of an answer. A mistake here is an error and never a lost game."""
    early = exercise == "early-challenge"
    # A pair of bytes values arrives at the page as a message with a tag, not as a list.
    message_and_tag = isinstance(raw, tuple) and len(raw) == 2 and all(isinstance(part, bytes) for part in raw)
    if not is_list(raw) or message_and_tag:
        raise TypeError("forge(oracle) must return a list of rounds. Put even a single round into a list.")
    if early and len(raw) != EARLY_ROUNDS:
        raise ValueError(f"This exercise has {EARLY_ROUNDS} rounds, but your list has {len(raw)}.")
    if not 1 <= len(raw) <= MAX_ROUNDS:
        raise ValueError(f"A proof has 1 to {MAX_ROUNDS} rounds, but your list has {len(raw)}.")
    allowed = (EARLY_PARTIES,) if early else PARTY_CHOICES
    proof = []
    for number, parties in enumerate(raw, 1):
        if not is_list(parties) or len(parties) not in allowed:
            raise ValueError(f"Round {number} must be a list with one (share, output) pair for each party: {' or '.join(map(str, allowed))} pairs.")
        if len(parties) != len(raw[0]):
            raise ValueError(f"Every round needs the same number of parties, but round {number} has {len(parties)} and round 1 has {len(raw[0])}.")
        views = []
        for index, view in enumerate(parties):
            where = f"Round {number}, party {index}"
            if not is_list(view) or len(view) != 2:
                raise TypeError(f"{where} must be a pair (share, output).")
            views.append(Party(read_numbers(view[0], COLUMNS, f"{where}: the share"),
                               read_numbers(view[1], ROWS, f"{where}: the output")))
        proof.append(views)
    return proof


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, claim=None, announced=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._exercise = exercise
        self._claim = claim or false_claim()
        self._announced = None
        if exercise == "early-challenge":
            self._announced = announced or [secrets.randbelow(EARLY_PARTIES) for _ in range(EARLY_ROUNDS)]
        self._calls = 0

    def info(self, *nothing):
        """The claim, and in early-challenge the size of the proof and the hidden parties."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if nothing not in ((), (None,), ([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        facts = {"A": [list(row) for row in self._claim.A], "b": list(self._claim.b), "q": Q}
        if self._announced:
            facts.update(parties=EARLY_PARTIES, rounds=EARLY_ROUNDS, hidden_parties=list(self._announced))
        return facts

    def finish(self, answer):
        return judge(read_proof(answer, self._exercise), self._claim, self._announced)


def create_game(exercise):
    return Game(exercise)
