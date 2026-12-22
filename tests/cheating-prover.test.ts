import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import {
  COLUMNS,
  EARLY_PARTIES,
  EARLY_ROUNDS,
  FIELD,
  INFO_LIMIT,
  MAX_ROUNDS,
  PARTY_CHOICES,
  ROWS,
  announceHiddenParties,
  commitAndChallenge,
  createCheatingProverGame,
  evaluateProof,
  explainProof,
  falseClaim,
  hasNoWitness,
  readProof,
  type ChallengeTime,
  type PartyView,
  type Proof,
} from '../src/challenge/cheating-prover';
import { generateStatement, type Statement } from '../src/mpcith';
import { bytesToHex, commit, hexToBytes } from '../src/sharing';

/** Values computed with awk and sha256sum, outside this repository. */
const fixture = JSON.parse(
  readFileSync(new URL('../python/fixtures/cheating-prover.json', import.meta.url), 'utf8'),
) as {
  q: number; A: number[][]; b: number[]; w: number[]; w_times_b: number;
  rounds: {
    false_party: number; honest_total: number[]; missing: number[]; merkle_root: string;
    parties: { share: number[]; honest_output: number[]; output: number[]; salt: string; commitment: string }[];
  }[];
  verifier: { message: string; challenge: string; hidden_parties: number[]; accepted: boolean }[];
  commitment_example: { salt: string; value: string; commitment: string };
};
const CLAIM: Statement = { A: fixture.A, b: fixture.b, q: fixture.q };
const FIXTURE_PROOF: Proof = fixture.rounds.map((round) => round.parties.map(({ share, output }) => ({ share, output })));

const mod = (value: number): number => ((value % FIELD) + FIELD) % FIELD;
const times = (A: number[][], x: number[]): number[] => A.map((row) => mod(row.reduce((sum, a, i) => sum + a * x[i]!, 0)));
const add = (left: number[], right: number[]): number[] => left.map((value, i) => mod(value + right[i]!));
const random = (): number => Math.floor(Math.random() * FIELD);

/**
 * A round of honest outputs for random shares. The missing amount is then added to the outputs of the
 * parties in `liars`. With two liars, each of them gets a part of it.
 */
function makeRound({ A, b }: Statement, parties: number, liars: readonly number[]): PartyView[] {
  const shares = Array.from({ length: parties }, () => [random(), random()]);
  const outputs = shares.map((share) => times(A, share));
  let missing = b.map((value, row) => mod(value - outputs.reduce((sum, output) => sum + output[row]!, 0)));
  liars.forEach((liar, i) => {
    const part = i === liars.length - 1 ? missing : [mod(missing[0]! + 1), missing[1]!, missing[2]!];
    outputs[liar] = add(outputs[liar]!, part);
    missing = missing.map((value, row) => mod(value - part[row]!));
  });
  return shares.map((share, party) => ({ share, output: outputs[party]! }));
}

/** Every list of `rounds` hidden parties. The verifier chooses each of them equally often. */
const everyChoice = (parties: number, rounds: number): number[][] => rounds === 0 ? [[]]
  : everyChoice(parties, rounds - 1).flatMap((rest) => Array.from({ length: parties }, (_, party) => [...rest, party]));

type Info = { A: number[][]; b: number[]; q: number; parties?: number; rounds?: number; hidden_parties?: number[] };
const info = async (game: StudentGame<Proof>): Promise<Info> => await game.oracles.info(null) as unknown as Info;
const wire = (proof: Proof): unknown => proof.map((round) => round.map(({ share, output }) => [share, output]));

async function play(time: ChallengeTime, answer: (given: Info) => Proof) {
  const game = await createCheatingProverGame(time);
  return game.finish(game.parseResult(wire(answer(await info(game)))));
}

describe('cheating prover Challenge', () => {
  it('pins the sizes, the free info calls and the values that each exercise discloses', async () => {
    expect([ROWS, COLUMNS, FIELD, INFO_LIMIT, EARLY_PARTIES, EARLY_ROUNDS, MAX_ROUNDS]).toEqual([3, 2, 251, 8, 4, 3, 4]);
    expect(PARTY_CHOICES).toEqual([2, 4, 8]);
    const early = await createCheatingProverGame('early-challenge', { claim: CLAIM, announced: [2, 0, 3] });
    expect(await info(early)).toEqual({ A: fixture.A, b: fixture.b, q: 251, parties: 4, rounds: 3, hidden_parties: [2, 0, 3] });
    const late = await createCheatingProverGame('late-challenge', { claim: CLAIM });
    expect(await info(late)).toEqual({ A: fixture.A, b: fixture.b, q: 251 });
  });

  it('reproduces the commitments, roots, challenges and decisions that were computed outside this repository', async () => {
    const example = fixture.commitment_example;
    expect(bytesToHex((await commit(hexToBytes(example.value), hexToBytes(example.salt))).commitment)).toBe(example.commitment);

    for (const round of fixture.rounds) {
      round.parties.forEach(({ share, honest_output: honest, output }, party) => {
        expect(times(fixture.A, share)).toEqual(honest);
        expect(output).toEqual(party === round.false_party ? add(honest, round.missing) : honest);
      });
      expect(add(round.honest_total, round.missing)).toEqual(fixture.b);
    }

    expect(fixture.verifier.map((row) => row.accepted)).toEqual([false, false, false, true]);
    for (const row of fixture.verifier) {
      const result = await evaluateProof(FIXTURE_PROOF, CLAIM, null, {
        salt: (round, party) => hexToBytes(fixture.rounds[round]!.parties[party]!.salt),
        message: () => hexToBytes(row.message),
      });
      expect(result.commitments.map((round) => round.map(bytesToHex)))
        .toEqual(fixture.rounds.map((round) => round.parties.map((party) => party.commitment)));
      expect(result.signature.merkleRoots.map(bytesToHex)).toEqual(fixture.rounds.map((round) => round.merkle_root));
      expect(bytesToHex(result.signature.challenge)).toBe(row.challenge);
      expect(result.signature.hiddenParties).toEqual(row.hidden_parties);
      expect(result.totals).toEqual([fixture.b, fixture.b]);
      expect(result.won).toBe(row.accepted);
    }
  });

  it('makes a new claim without a witness for every game', async () => {
    // The fixture proves with w that its claim is false: w is orthogonal to A and not to b.
    expect(times([0, 1].map((column) => fixture.A.map((row) => row[column]!)), fixture.w)).toEqual([0, 0]);
    expect(times([fixture.b], fixture.w)).toEqual([fixture.w_times_b]);
    expect(fixture.w_times_b).not.toBe(0);
    expect(hasNoWitness(CLAIM)).toBe(true);
    for (let i = 0; i < 20; i += 1) {
      expect(hasNoWitness((await generateStatement(COLUMNS, ROWS, FIELD)).statement)).toBe(false);
    }

    // Try all 63,001 vectors x for one new claim.
    const claim = await falseClaim();
    expect([claim.A.length, claim.A[0]!.length, claim.b.length, claim.q]).toEqual([3, 2, 3, 251]);
    let witnesses = 0;
    for (let x = 0; x < FIELD * FIELD; x += 1) {
      const output = times(claim.A, [Math.floor(x / FIELD), x % FIELD]);
      if (output.every((value, row) => value === claim.b[row])) witnesses += 1;
    }
    expect(witnesses).toBe(0);

    // A drawn matrix whose last column can be made from the other two is thrown away.
    const drawn = [[[1, 2, 3], [4, 5, 9], [7, 8, 15]], [[1, 2, 3], [4, 5, 9], [7, 8, 16]]];
    const next = await falseClaim(async () => ({ statement: { A: drawn.shift()!, b: [0, 0, 0], q: FIELD } }));
    expect(next).toEqual({ A: [[1, 2], [4, 5], [7, 8]], b: [3, 9, 16], q: FIELD });

    const games = await Promise.all([0, 1, 2].map(async () => info(await createCheatingProverGame('late-challenge'))));
    expect(new Set(games.map((game) => JSON.stringify(game.A))).size).toBe(3);
    expect(new Set(games.map((game) => JSON.stringify(game.b))).size).toBe(3);
  });

  it('needs the right total and correct opened outputs, each on its own', async () => {
    const conditions = async (proof: Proof, hidden: number[]): Promise<unknown> => {
      const { outputsAddUp, openedPartiesPass, won } = await evaluateProof(proof, CLAIM, hidden);
      return { outputsAddUp, openedPartiesPass, won };
    };
    const honest = makeRound(CLAIM, 4, []);
    const cheat = makeRound(CLAIM, 4, [1]);
    expect(await conditions([cheat], [1])).toEqual({ outputsAddUp: true, openedPartiesPass: true, won: true });
    expect(await conditions([cheat], [2])).toEqual({ outputsAddUp: true, openedPartiesPass: false, won: false });
    // Honest shares of a wrong vector: verify() accepts all opened parties, and only the total is wrong.
    expect(await conditions([honest], [1])).toEqual({ outputsAddUp: false, openedPartiesPass: true, won: false });
    // One wrong round is enough to lose, in the first place and in the last.
    for (const proof of [[honest, cheat, cheat], [cheat, cheat, honest]]) {
      expect(await conditions(proof, [1, 1, 1])).toEqual({ outputsAddUp: false, openedPartiesPass: true, won: false });
    }
    expect(await conditions([cheat, cheat, cheat], [1, 1, 0])).toEqual({ outputsAddUp: true, openedPartiesPass: false, won: false });
    // A total that is wrong in the last row only.
    const nearly = cheat.map((view, party) => party === 1 ? { ...view, output: [view.output[0]!, view.output[1]!, mod(view.output[2]! + 1)] } : view);
    expect(await conditions([nearly], [1])).toEqual({ outputsAddUp: false, openedPartiesPass: true, won: false });
  });

  it('accepts one false output for exactly one choice of the hidden parties, and two false outputs never', async () => {
    for (const [parties, rounds] of [[2, 1], [4, 1], [8, 1], [2, 3], [4, 2]] as const) {
      const liars = Array.from({ length: rounds }, () => Math.floor(Math.random() * parties));
      const one = liars.map((liar) => makeRound(CLAIM, parties, [liar]));
      const two = liars.map((liar) => makeRound(CLAIM, parties, [liar, (liar + 1) % parties]));
      const accepted: number[][] = [];
      for (const hidden of everyChoice(parties, rounds)) {
        if ((await evaluateProof(one, CLAIM, hidden)).won) accepted.push(hidden);
        const lost = await evaluateProof(two, CLAIM, hidden);
        expect([lost.outputsAddUp, lost.won]).toEqual([true, false]);
      }
      expect(accepted).toEqual([liars]);
    }
  });

  it('hides the announced parties in the first exercise, and announces new ones in every game', async () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i += 1) announceHiddenParties().forEach((party, round) => seen.add(`${round}:${party}`));
    expect([...seen].sort()).toEqual(everyChoice(3, 1).flatMap(([round]) => [0, 1, 2, 3].map((party) => `${round}:${party}`)));

    for (let i = 0; i < 4; i += 1) {
      const won = await play('early-challenge', (given) => given.hidden_parties!.map((party) => makeRound(given as Statement, 4, [party])));
      expect(won).toMatchObject({ won: true, title: 'The verifier accepted a false claim' });
      const wrongParty = await play('early-challenge', (given) => given.hidden_parties!.map((party) => makeRound(given as Statement, 4, [(party + 1) % 4])));
      expect(wrongParty).toMatchObject({ won: false, title: 'The verifier opened a false output' });
      const honest = await play('early-challenge', (given) => given.hidden_parties!.map(() => makeRound(given as Statement, 4, [])));
      expect(honest).toMatchObject({ won: false, title: 'The outputs do not add up to b' });
    }
  });

  it('chooses the hidden parties of the second exercise after the commitments, with new randomness', async () => {
    const order: string[] = [];
    await commitAndChallenge(FIXTURE_PROOF, null, {
      salt: (round, party) => { order.push(`salt ${round} ${party}`); return new Uint8Array(16); },
      message: () => { order.push('message'); return new Uint8Array(16); },
    });
    expect(order).toHaveLength(9);
    expect(order.at(-1)).toBe('message');

    const runs = await Promise.all(Array.from({ length: 40 }, () => commitAndChallenge(FIXTURE_PROOF, null)));
    expect(new Set(runs.map((run) => bytesToHex(run.message))).size).toBe(40);
    expect(runs.every((run) => run.message.length === 16)).toBe(true);
    expect(new Set(runs.map((run) => bytesToHex(run.commitments[0]![0]!))).size).toBe(40);

    // With the same salts, and so the same commitments, the choice still changes.
    // One party is missing from 200 choices with probability 4 * (3/4)^200, about 1e-24.
    const chosen = new Set<number>();
    const roots = new Set<string>();
    for (let i = 0; i < 200; i += 1) {
      const { signature } = await commitAndChallenge(FIXTURE_PROOF, null, { salt: () => new Uint8Array(16) });
      chosen.add(signature.hiddenParties[0]!);
      roots.add(bytesToHex(signature.merkleRoots[0]!));
    }
    expect([[...chosen].sort(), roots.size]).toEqual([[0, 1, 2, 3], 1]);
  });

  it('measures the predicted rate (1/N)^rounds for four sizes', { timeout: 60_000 }, async () => {
    // The bounds hold for a correct game in all but 1 of a billion runs (exact binomial sums).
    for (const [parties, rounds, games, low, high] of [
      [4, 1, 200, 16, 90], [2, 1, 100, 20, 80], [8, 1, 200, 2, 57], [2, 3, 200, 2, 57],
    ] as const) {
      let wins = 0;
      for (let game = 0; game < games; game += 1) {
        const result = await play('late-challenge', (given) => Array.from({ length: rounds }, () => makeRound(given as Statement, parties, [0])));
        wins += Number(result.won);
      }
      expect(wins, `${parties} parties, ${rounds} rounds`).toBeGreaterThanOrEqual(low);
      expect(wins, `${parties} parties, ${rounds} rounds`).toBeLessThanOrEqual(high);
    }
  });

  it('names the first thing that went wrong in plain words', async () => {
    const explain = async (proof: Proof, hidden: number[]): Promise<string> => {
      const { title, detail } = explainProof(await evaluateProof(proof, CLAIM, hidden), CLAIM);
      return `${title}: ${detail}`;
    };
    const cheat = makeRound(CLAIM, 4, [1]);
    const honest = fixture.rounds[0]!.parties.map(({ share, honest_output: output }) => ({ share, output }));
    expect(await explain([cheat], [1])).toBe('The verifier accepted a false claim: Hidden: party 1 in round 1. All other parties were opened. The verifier found no mistake in them. But no x satisfies A·x = b.');
    expect(await explain([cheat, cheat, cheat], [1, 1, 3])).toBe('The verifier opened a false output: Hidden: party 1 in round 1, party 1 in round 2, party 3 in round 3. All other parties were opened. The verifier refused the proof and gave this reason: Local MPC output mismatch in round 3, party 1. The output of that party is not A·share.');
    // The total is named first, even when an opened output is false too.
    expect(await explain([makeRound(CLAIM, 4, [0]), honest], [1, 1])).toBe('The outputs do not add up to b: In round 2 the outputs of all parties add up to [27, 114, 63], but b is [233, 88, 86]. The verifier checks this total first, so it refused the proof.');
  });

  it('refuses every answer of the wrong shape or with a wrong number', () => {
    const party = [[1, 2], [3, 4, 5]];
    const round = [party, party, party, party];
    const late = (raw: unknown) => () => readProof(raw, 'late-challenge');
    const early = (raw: unknown) => () => readProof(raw, 'early-challenge');
    const with1 = (view: unknown): unknown => [[party, view]];

    expect(readProof([round], 'late-challenge')).toEqual([[1, 2, 3, 4].map(() => ({ share: [1, 2], output: [3, 4, 5] }))]);
    expect(readProof(with1([[0, 250], [250, 0, -0]]), 'late-challenge')[0]![1]).toEqual({ share: [0, 250], output: [250, 0, 0] });
    expect(readProof([round, round, round], 'early-challenge')).toHaveLength(3);
    for (const parties of PARTY_CHOICES) expect(readProof([Array(parties).fill(party)], 'late-challenge')[0]).toHaveLength(parties);

    for (const raw of [null, 'proof', 7, { rounds: [round] }, new Uint8Array(4), { message: new Uint8Array(1), tag: new Uint8Array(1) }]) {
      expect(late(raw)).toThrow('must return a list of rounds');
    }
    expect(late([])).toThrow('A proof has 1 to 4 rounds, but your list has 0.');
    expect(late(Array(MAX_ROUNDS).fill(round))).not.toThrow();
    expect(late(Array(MAX_ROUNDS + 1).fill(round))).toThrow('A proof has 1 to 4 rounds, but your list has 5.');
    expect(early([round])).toThrow('This exercise has 3 rounds, but your list has 1.');
    expect(early([round, round, round, round])).toThrow('This exercise has 3 rounds');
    expect(early([round, [party, party], round])).toThrow('Round 2 must be a list with one (share, output) pair for each party: 4 pairs.');
    for (const wrong of [[party], [party, party, party], round.concat(round, [party]), 'ab', null, new Uint8Array(4)]) {
      expect(late([wrong])).toThrow('Round 1 must be a list with one (share, output) pair for each party: 2 or 4 or 8 pairs.');
    }
    expect(late([round, [party, party]])).toThrow('Every round needs the same number of parties, but round 2 has 2 and round 1 has 4.');
    for (const wrong of [null, 5, 'ab', [[1, 2]], [[1, 2], [3, 4, 5], 6]]) {
      expect(late(with1(wrong))).toThrow('Round 1, party 1 must be a pair (share, output).');
    }
    for (const share of [7, [1], [1, 2, 3], Uint8Array.of(1, 2)]) {
      expect(late(with1([share, [3, 4, 5]]))).toThrow('Round 1, party 1: the share must be a list of 2 whole numbers.');
    }
    for (const output of [7, [3, 4], [3, 4, 5, 6], Uint8Array.of(3, 4, 5)]) {
      expect(late(with1([[1, 2], output]))).toThrow('Round 1, party 1: the output must be a list of 3 whole numbers.');
    }
    for (const number of [-1, 251, 1.5, '1', true, null, Number.NaN]) {
      expect(late(with1([[1, number], [3, 4, 5]]))).toThrow('Round 1, party 1: the share must contain whole numbers from 0 to 250 only. Add % q to your arithmetic.');
      expect(late(with1([[1, 2], [3, 4, number]]))).toThrow('Round 1, party 1: the output must contain whole numbers from 0 to 250 only.');
    }
  });

  it('stops the game on an argument to info(), too many calls or a wrong answer for this exercise', async () => {
    const game = await createCheatingProverGame('late-challenge');
    await expect(game.oracles.info('b')).rejects.toThrow('Call oracle.info() with nothing between the parentheses.');
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);

    const busy = await createCheatingProverGame('late-challenge');
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);

    const party = [[1, 2], [3, 4, 5]];
    const small = [[party, party]];
    expect((await createCheatingProverGame('late-challenge')).parseResult(small)).toHaveLength(1);
    const early = await createCheatingProverGame('early-challenge');
    expect(() => early.parseResult(small)).toThrow('This exercise has 3 rounds');
  });

  it('records the proof, the hidden parties and both decisions', async () => {
    const accepted = fixture.verifier.at(-1)!;
    const game = await createCheatingProverGame('late-challenge', { claim: CLAIM, message: () => hexToBytes(accepted.message), salt: (round, party) => hexToBytes(fixture.rounds[round]!.parties[party]!.salt) });
    const outcome = await game.finish(game.parseResult(wire(FIXTURE_PROOF)));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      exercise: 'late-challenge',
      A: fixture.A, b: fixture.b, q: 251, parties: 4, rounds: 2,
      returned_proof: wire(FIXTURE_PROOF),
      hidden_parties: [0, 2],
      totals_of_the_outputs: [fixture.b, fixture.b],
      outputs_add_up_to_b: true,
      opened_parties_pass: true,
      verifier_reason: '',
    });
    const refused = await createCheatingProverGame('early-challenge', { claim: CLAIM, announced: [0, 2, 1] });
    const lost = await refused.finish(refused.parseResult(wire([...FIXTURE_PROOF, makeRound(CLAIM, 4, [2])])));
    expect(lost.record).toMatchObject({
      exercise: 'early-challenge', rounds: 3, hidden_parties: [0, 2, 1], outputs_add_up_to_b: true,
      opened_parties_pass: false, verifier_reason: 'Local MPC output mismatch in round 3, party 2',
    });
    // Honest outputs: every opened party is correct, and only the total is wrong.
    const honest = await createCheatingProverGame('late-challenge', { claim: CLAIM });
    const missed = await honest.finish(honest.parseResult(wire([makeRound(CLAIM, 2, [])])));
    expect(missed.won).toBe(false);
    expect(missed.record).toMatchObject({ outputs_add_up_to_b: false, opened_parties_pass: true, verifier_reason: '' });
  });
});
