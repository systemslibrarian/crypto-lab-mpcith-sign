"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import itertools
import json
import secrets
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "cheating-prover.json").read_text(encoding="utf-8"))
CLAIM = oracle.Claim(FIXTURE["A"], FIXTURE["b"])
PROOF = [[oracle.Party(party["share"], party["output"]) for party in parties["parties"]] for parties in FIXTURE["rounds"]]
SALTS = [[bytes.fromhex(party["salt"]) for party in parties["parties"]] for parties in FIXTURE["rounds"]]


def make_round(claim, parties, corrupt):
    """Honest outputs for random shares. The missing amount goes to the listed parties, split when there are two."""
    shares = [[secrets.randbelow(251), secrets.randbelow(251)] for _ in range(parties)]
    outputs = [oracle.times(claim.A, share) for share in shares]
    missing = [(b - total) % 251 for b, total in zip(claim.b, oracle.add_up(outputs))]
    parts = [missing] if len(corrupt) == 1 else [[missing[0] + 1, *missing[1:]], [-1, 0, 0]]
    for party, part in zip(corrupt, parts):
        outputs[party] = oracle.add_up([outputs[party], part])
    return [oracle.Party(share, output) for share, output in zip(shares, outputs)]


def program(path, *changes):
    """Load a program of the kit, with some of its text replaced."""
    text = (ROOT / path).read_text(encoding="utf-8")
    for before, after in changes:
        assert text.count(before) == 1, before
        text = text.replace(before, after)
    space = {}
    exec(compile(text, str(path), "exec"), space)
    return space["forge"]


def wins(forge, exercise, games):
    return sum(run_game.play(forge, exercise).won for _ in range(games))


class ProtocolTests(unittest.TestCase):
    def test_values_computed_outside_the_kit_are_reproduced(self):
        example = {name: bytes.fromhex(value) for name, value in FIXTURE["commitment_example"].items()}
        whole = oracle.Party(example["value"][:2], example["value"][2:])
        self.assertEqual(oracle.commit(example["salt"], whole), example["commitment"])
        for number, parties in enumerate(FIXTURE["rounds"]):
            honest = [oracle.times(CLAIM.A, party["share"]) for party in parties["parties"]]
            self.assertEqual(honest, [party["honest_output"] for party in parties["parties"]])
            self.assertEqual(oracle.add_up(honest), parties["honest_total"])
            self.assertEqual(oracle.add_up([parties["honest_total"], parties["missing"]]), CLAIM.b)
            false = parties["false_party"]
            self.assertEqual(oracle.add_up([honest[false], parties["missing"]]), PROOF[number][false].output)
        for row in FIXTURE["verifier"]:
            message = bytes.fromhex(row["message"])
            seen = oracle.commit_and_challenge(PROOF, salts=SALTS, message=message)
            self.assertEqual([[leaf.hex() for leaf in leaves] for leaves in seen.commitments],
                             [[party["commitment"] for party in parties["parties"]] for parties in FIXTURE["rounds"]])
            self.assertEqual([root.hex() for root in seen.roots], [parties["merkle_root"] for parties in FIXTURE["rounds"]])
            self.assertEqual((seen.challenge.hex(), seen.hidden), (row["challenge"], row["hidden_parties"]))
            self.assertEqual(oracle.judge(PROOF, CLAIM, salts=SALTS, message=message).won, row["accepted"])

    def test_no_claim_has_a_witness(self):
        self.assertTrue(oracle.has_no_witness(CLAIM))
        for _ in range(50):
            A = oracle.false_claim().A
            x = [secrets.randbelow(251), secrets.randbelow(251)]
            self.assertFalse(oracle.has_no_witness(oracle.Claim(A, oracle.times(A, x))))
        claim = oracle.false_claim()
        self.assertNotIn(claim.b, [oracle.times(claim.A, x) for x in itertools.product(range(251), repeat=2)])
        self.assertNotEqual(claim, oracle.false_claim())

    def test_the_merkle_path_belongs_to_one_place(self):
        for size in (2, 4, 8):
            leaves = [secrets.token_bytes(32) for _ in range(size)]
            root = oracle.merkle_layers(leaves)[-1][0]
            for index in range(size):
                path = oracle.merkle_path(leaves, index)
                self.assertEqual(oracle.follow_path(leaves[index], index, path), root)
                self.assertNotEqual(oracle.follow_path(leaves[index], index ^ 1, path), root)

    def test_a_changed_opening_is_refused(self):
        seen = oracle.commit_and_challenge(PROOF, announced=[0, 2])
        self.assertIsNone(oracle.refusal(PROOF, CLAIM, seen))
        share = [1, 2]
        changed = [PROOF[0], [oracle.Party(share, oracle.times(CLAIM.A, share)), *PROOF[1][1:]]]
        self.assertEqual(oracle.refusal(changed, CLAIM, seen), "Merkle proof failed in round 2, party 0")


class GameTests(unittest.TestCase):
    def test_one_false_output_passes_for_one_choice_and_two_never(self):
        for parties, rounds in ((2, 1), (4, 1), (8, 1), (2, 3), (4, 2)):
            corrupt = [secrets.randbelow(parties) for _ in range(rounds)]
            one = [make_round(CLAIM, parties, [party]) for party in corrupt]
            two = [make_round(CLAIM, parties, [party, (party + 1) % parties]) for party in corrupt]
            choices = list(itertools.product(range(parties), repeat=rounds))
            self.assertEqual([choice for choice in choices if oracle.judge(one, CLAIM, choice).won], [tuple(corrupt)])
            self.assertEqual({oracle.judge(two, CLAIM, choice).title for choice in choices}, {"The verifier opened a false output"})

    def test_each_win_condition_and_its_explanation(self):
        cheat, honest = make_round(CLAIM, 4, [1]), make_round(CLAIM, 4, [])
        self.assertEqual(oracle.judge([cheat], CLAIM, [1]), (True, "The verifier accepted a false claim", "Hidden: party 1 in round 1. All other parties were opened. The verifier found no mistake in them. But no x satisfies A·x = b."))
        opened = oracle.judge([cheat, cheat, cheat], CLAIM, [1, 1, 3])
        self.assertEqual(opened, (False, "The verifier opened a false output", "Hidden: party 1 in round 1, party 1 in round 2, party 3 in round 3. All other parties were opened. The verifier refused the proof and gave this reason: Local MPC output mismatch in round 3, party 1. The output of that party is not A·share."))
        # The opened parties of an honest round are all correct. Only the total is wrong, and that is enough.
        self.assertIsNone(oracle.refusal([honest], CLAIM, oracle.commit_and_challenge([honest], [1])))
        for proof in ([honest, cheat, cheat], [cheat, cheat, honest]):
            self.assertEqual(oracle.judge(proof, CLAIM, [1, 1, 1]).title, "The outputs do not add up to b")
        first = [oracle.Party(party["share"], party["honest_output"]) for party in FIXTURE["rounds"][0]["parties"]]
        self.assertEqual(oracle.judge([first], CLAIM).detail, "In round 1 the outputs of all parties add up to [27, 114, 63], but b is [233, 88, 86]. The verifier checks this total first, so it refused the proof.")

    def test_info_and_fresh_games(self):
        early = oracle.Game("early-challenge", CLAIM, [2, 0, 3]).info()
        self.assertEqual(early, {"A": CLAIM.A, "b": CLAIM.b, "q": 251, "parties": 4, "rounds": 3, "hidden_parties": [2, 0, 3]})
        self.assertEqual(oracle.Game("late-challenge", CLAIM).info(), {"A": CLAIM.A, "b": CLAIM.b, "q": 251})
        games = [oracle.create_game("early-challenge").info() for _ in range(40)]
        self.assertEqual(len({str(game["A"]) for game in games}), 40)
        # Each of the four parties is missing from 120 choices with probability about 1e-15.
        self.assertEqual({party for game in games for party in game["hidden_parties"]}, {0, 1, 2, 3})
        transcripts = [oracle.commit_and_challenge(PROOF, salts=SALTS) for _ in range(200)]
        self.assertEqual({seen.hidden[0] for seen in transcripts}, {0, 1, 2, 3})
        self.assertEqual(len({oracle.commit_and_challenge(PROOF).roots[0] for _ in range(20)}), 20)

    def test_wrong_answers_are_errors_with_the_words_of_the_page(self):
        party = ([1, 2], [3, 4, 5])
        four = [party] * 4
        pairs = "must be a list with one (share, output) pair for each party: "
        numbers = " must contain whole numbers from 0 to 250 only. Add % q to your arithmetic."
        rows = [(raw, "forge(oracle) must return a list of rounds. Put even a single round into a list.")
                for raw in (None, "proof", 7, {"rounds": [four]}, bytes(4), (b"m", b"t"))]
        rows += [
            ([], "A proof has 1 to 4 rounds, but your list has 0."),
            ([four] * 5, "A proof has 1 to 4 rounds, but your list has 5."),
            ([four, [party] * 2], "Every round needs the same number of parties, but round 2 has 2 and round 1 has 4."),
        ]
        rows += [([wrong], f"Round 1 {pairs}2 or 4 or 8 pairs.") for wrong in ([party], [party] * 3, [party] * 9, "ab", None, bytes(4))]
        rows += [([[party, wrong]], "Round 1, party 1 must be a pair (share, output).") for wrong in (None, 5, "ab", [[1, 2]], [[1, 2], [3, 4, 5], 6])]
        rows += [([[party, (wrong, [3, 4, 5])]], "Round 1, party 1: the share must be a list of 2 whole numbers.") for wrong in (7, [1], [1, 2, 3], b"\1\2")]
        rows += [([[party, ([1, 2], wrong)]], "Round 1, party 1: the output must be a list of 3 whole numbers.") for wrong in (7, [3, 4], [3, 4, 5, 6], b"\3\4\5")]
        for wrong in (-1, 251, 1.5, "1", True, None, float("nan")):
            rows += [([[party, ([1, wrong], [3, 4, 5])]], f"Round 1, party 1: the share{numbers}"), ([[party, ([1, 2], [3, 4, wrong])]], f"Round 1, party 1: the output{numbers}")]
        for raw, message in rows:
            with self.assertRaises((TypeError, ValueError)) as caught:
                oracle.create_game("late-challenge").finish(raw)
            self.assertEqual(str(caught.exception), message)
        for raw, message in (([four], "This exercise has 3 rounds, but your list has 1."), ([four] * 4, "This exercise has 3 rounds, but your list has 4."), ([four, [party] * 2, four], f"Round 2 {pairs}4 pairs.")):
            with self.assertRaises(ValueError) as caught:
                oracle.create_game("early-challenge").finish(raw)
            self.assertEqual(str(caught.exception), message)
        # Lists and tuples are alike, and the page receives 5.0 as 5.
        self.assertEqual(oracle.read_proof((([(1.0, 2), (3, 4, 250)], party),), "late-challenge")[0][0], ([1, 2], [3, 4, 250]))
        self.assertIs(type(oracle.read_proof([[([1.0, 2], [3, 4, 5]), party]], "late-challenge")[0][0].share[0]), int)

    def test_info_takes_nothing_and_has_a_limit(self):
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            oracle.create_game("late-challenge").info("b")
        game = oracle.create_game("late-challenge")
        for _ in range(8):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_the_solution_with_the_announced_parties_always_wins(self):
        path = "solutions/early_challenge.py"
        self.assertEqual(wins(program(path), "early-challenge", 25), 25)
        # The control corrupts the next party, which the verifier opens.
        control = program(path, ("corrupt = hidden", "corrupt = (hidden + 1) % 4"))
        self.assertEqual(wins(control, "early-challenge", 25), 0)

    def test_the_rate_without_the_announcement_is_the_predicted_one(self):
        # The bounds hold for a correct game in all but 1 of a billion runs (exact binomial sums).
        path = "solutions/late_challenge.py"
        for parties, rounds, low, high in ((4, 1, 51, 155), (2, 1, 139, 261), (8, 1, 15, 94), (2, 3, 15, 94), (4, 2, 2, 59)):
            forge = program(path, ("PARTIES = 4", f"PARTIES = {parties}"), ("ROUNDS = 1 ", f"ROUNDS = {rounds} "))
            count = wins(forge, "late-challenge", 400)
            self.assertTrue(low <= count <= high, f"{parties} parties, {rounds} rounds: {count} wins in 400 games")

    def test_starters_run_and_win_nothing(self):
        for exercise in oracle.EXERCISES:
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / "starters" / f"{exercise.replace('-', '_')}.py"), "--trials", "10"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(f"{exercise}: 0/10 wins", done.stdout)
            self.assertIn("The outputs do not add up to b", done.stdout)

    def test_the_command_line_plays_the_solutions(self):
        for name, line in (("early_challenge", "early-challenge: 3/3 wins"), ("late_challenge", "late-challenge: ")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / "solutions" / f"{name}.py"), "--trials", "3"]
            self.assertIn(line, subprocess.run(command, capture_output=True, text=True, check=True).stdout)


if __name__ == "__main__":
    unittest.main()
