# MPC-in-the-Head Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-mpcith-sign/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/early_challenge.py` and read it. It already gives every party a random share
   and computes the outputs honestly.
2. Run it. The outputs do not add up to b, so it wins no games yet.

   ```sh
   python3 run_game.py starters/early_challenge.py
   ```

3. Change the program until it wins every game. Then do the same with
   `starters/late_challenge.py`. There you cannot win every game. Predict your success rate
   first, and then measure it:

   ```sh
   python3 run_game.py starters/late_challenge.py --trials 400
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| File | Your program receives from `oracle.info()` | When the verifier chooses |
| --- | --- | --- |
| `early_challenge.py` | the claim `A`, `b`, `q`, the numbers `parties` (4) and `rounds` (3), and the list `hidden_parties` | before you commit, which is a mistake |
| `late_challenge.py` | the claim `A`, `b`, `q` | after you commit, which is the right order |

The claim says that some x satisfies A·x = b (mod 251). It is false in every game, so nobody has
a witness and no honest proof exists.

Your program returns a list of rounds. A round is a list with one pair `(share, output)` for each
party. A share is a list of 2 whole numbers and an output is a list of 3 whole numbers, all from
0 to 250. In the second exercise you choose the size: 2, 4 or 8 parties and 1 to 4 rounds.
Parties are counted from 0, as in a Python list.

The game commits to your values and opens all parties except the hidden one. You win when both of
these are true in every round:

1. The outputs of all parties add up to b (mod 251).
2. Every opened party has output = A·share (mod 251).

You may call `oracle.info()` up to 8 times per game.

`run_game.py` prints what happened in the games, then your success rate with a 95% interval.
Add `--trials 100` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: one worked answer for each exercise. Try it yourself first.
- `oracle.py`: the commitments, the verifier and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a small teaching proof. A real signature scheme uses a hard problem, many more rounds or
parties, and a maintained and reviewed library.
