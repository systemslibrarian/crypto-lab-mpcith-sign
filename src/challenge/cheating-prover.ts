/**
 * Challenge game: a prover without a witness tries to get a false claim accepted.
 *
 * The claim is A·x = b, and every game makes one that no x satisfies. The student returns the
 * share and the output of every party, for every round. The game commits to them, lets the
 * verifier choose the hidden parties, opens all others and runs the lab's own verify().
 *
 * One check is made here: the outputs of ALL parties must add up to b. The lab's verify() sees
 * only the opened parties, so it cannot notice a wrong total. Exhibit 2b keeps the total right by
 * construction. Here the program has to do that, and the game checks it.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { generateStatement, verify, type MPCSignature, type Statement } from '../mpcith';
import { commit, merkleProof, merkleRoot } from '../sharing';

/** Does the verifier name the hidden parties before the program answers, or after it? */
export type ChallengeTime = 'early-challenge' | 'late-challenge';

/** Public numbers of every claim: A has 3 rows and 2 columns, and all arithmetic is mod 251. */
export const ROWS = 3;
export const COLUMNS = 2;
export const FIELD = 251;

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** The proof size of the first exercise. */
export const EARLY_PARTIES = 4;
export const EARLY_ROUNDS = 3;
/** The proof sizes that a program may choose in the second exercise. */
export const PARTY_CHOICES: readonly number[] = [2, 4, 8];
export const MAX_ROUNDS = 4;

/** What one party holds: its share of the pretended witness and the output it publishes. */
export interface PartyView {
  readonly share: number[];
  readonly output: number[];
}

/** One list of parties for each round. All rounds have the same number of parties. */
export type Proof = readonly (readonly PartyView[])[];

/** The random values of a game. Only tests replace them. */
export interface ProofRandomness {
  readonly salt?: (round: number, party: number) => Uint8Array;
  readonly message?: () => Uint8Array;
}

export interface ProofTranscript {
  readonly commitments: readonly (readonly Uint8Array[])[];
  /** The verifier's own random message. It is drawn after every commitment is fixed. */
  readonly message: Uint8Array;
  readonly signature: MPCSignature;
}

export interface ProofEvaluation extends ProofTranscript {
  /** The outputs of every round, added up mod q. */
  readonly totals: readonly (readonly number[])[];
  /** In every round, the outputs of all parties add up to b. */
  readonly outputsAddUp: boolean;
  /** The lab's verify() found nothing wrong with the opened parties. */
  readonly openedPartiesPass: boolean;
  /** Its own reason when it refused. */
  readonly reason: string;
  readonly won: boolean;
}

function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function sameNumbers(left: readonly number[], right: readonly number[]): boolean {
  return left.length === right.length && left.every((value, index) => value === right[index]);
}

/**
 * True when no x satisfies A·x = b. The two columns of A and b are then linearly independent, which
 * is the case exactly when the 3 by 3 matrix [A | b] has a determinant other than 0 (mod q).
 */
export function hasNoWitness({ A, b, q }: Statement): boolean {
  const [r, s, t] = A.map((row, index) => [...row, b[index]!]) as [number[], number[], number[]];
  const minor = (i: number, j: number): number => s[i]! * t[j]! - s[j]! * t[i]!;
  return (r[0]! * minor(1, 2) - r[1]! * minor(0, 2) + r[2]! * minor(0, 1)) % q !== 0;
}

/** A new claim that is false: the lab draws a random 3 by 3 matrix, and its last column becomes b. */
export async function falseClaim(
  draw: () => Promise<{ statement: Statement }> = () => generateStatement(ROWS, ROWS, FIELD),
): Promise<Statement> {
  for (;;) {
    const { A: square, q } = (await draw()).statement;
    const claim: Statement = {
      A: square.map((row) => row.slice(0, COLUMNS)),
      b: square.map((row) => row[COLUMNS]!),
      q,
    };
    if (hasNoWitness(claim)) return claim;
  }
}

/** The hidden parties of the first exercise, chosen before the program starts. */
export function announceHiddenParties(): number[] {
  return Array.from(randomBytes(EARLY_ROUNDS), (byte) => byte % EARLY_PARTIES);
}

/**
 * Commit to a proof with the lab's functions, then let the verifier choose. As in the lab, the hidden
 * party of a round comes from one byte of SHA-256(message ‖ Merkle roots). The message is random and is
 * drawn after the roots, so nobody can know the choice earlier. When the verifier has announced
 * its choice, the game draws messages until the hash gives the announced parties.
 */
export async function commitAndChallenge(
  proof: Proof,
  announced: readonly number[] | null,
  random: ProofRandomness = {},
): Promise<ProofTranscript> {
  const parties = proof[0]!.length;
  const salts = proof.map((round, r) => round.map((_, party) => random.salt?.(r, party)));
  const committed = await Promise.all(proof.map((round, r) => Promise.all(
    round.map(({ share, output }, party) => commit(Uint8Array.from([...share, ...output]), salts[r]![party])),
  )));
  const commitments = committed.map((round) => round.map((item) => item.commitment));
  const merkleRoots = await Promise.all(commitments.map((round) => merkleRoot(round)));

  for (;;) {
    const message = random.message?.() ?? randomBytes(16);
    const hashed = Uint8Array.from([message, ...merkleRoots].flatMap((part) => [...part]));
    const challenge = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', hashed));
    const hiddenParties = proof.map((_, r) => challenge[r]! % parties);
    if (announced && !sameNumbers(announced, hiddenParties)) continue;

    const revealedViews = await Promise.all(proof.map((round, r) => Promise.all(
      round.map(async (view, party) => party === hiddenParties[r] ? null : {
        share: view.share,
        output: view.output,
        salt: committed[r]![party]!.salt,
        merkleProof: (await merkleProof(commitments[r]!, party)).proof,
      }),
    )));
    return { commitments, message, signature: { merkleRoots, challenge, hiddenParties, revealedViews } };
  }
}

/** Play the verifier for one proof and state each win condition separately. */
export async function evaluateProof(
  proof: Proof,
  claim: Statement,
  announced: readonly number[] | null = null,
  random: ProofRandomness = {},
): Promise<ProofEvaluation> {
  const { b, q } = claim;
  const totals = proof.map((round) => b.map((_, row) => round.reduce((sum, { output }) => sum + output[row]!, 0) % q));
  const transcript = await commitAndChallenge(proof, announced, random);
  const size = { N: proof[0]!.length, tau: proof.length, q };
  const { valid, failureReason } = await verify(transcript.message, claim, transcript.signature, size);

  const outputsAddUp = totals.every((total) => sameNumbers(total, b));
  const openedPartiesPass = valid;
  return {
    ...transcript,
    totals,
    outputsAddUp,
    openedPartiesPass,
    reason: failureReason ?? '',
    won: outputsAddUp && openedPartiesPass,
  };
}

/** Say what happened in plain sentences, naming the first condition that failed. */
export function explainProof(result: ProofEvaluation, claim: Statement): { readonly title: string; readonly detail: string } {
  if (!result.outputsAddUp) {
    const r = result.totals.findIndex((total) => !sameNumbers(total, claim.b));
    return {
      title: 'The outputs do not add up to b',
      detail: `In round ${r + 1} the outputs of all parties add up to [${result.totals[r]!.join(', ')}], but b is [${claim.b.join(', ')}]. The verifier checks this total first, so it refused the proof.`,
    };
  }
  const names = result.signature.hiddenParties.map((party, r) => `party ${party} in round ${r + 1}`);
  const hidden = `Hidden: ${names.join(', ')}. All other parties were opened.`;
  if (!result.openedPartiesPass) {
    return {
      title: 'The verifier opened a false output',
      detail: `${hidden} The verifier refused the proof and gave this reason: ${result.reason}. The output of that party is not A·share.`,
    };
  }
  return {
    title: 'The verifier accepted a false claim',
    detail: `${hidden} The verifier found no mistake in them. But no x satisfies A·x = b.`,
  };
}

function readNumbers(raw: unknown, count: number, where: string): number[] {
  if (!Array.isArray(raw) || raw.length !== count) {
    throw new Error(`${where} must be a list of ${count} whole numbers.`);
  }
  return raw.map((value: unknown) => {
    if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value >= FIELD) {
      throw new Error(`${where} must contain whole numbers from 0 to ${FIELD - 1} only. Add % q to your arithmetic.`);
    }
    return value + 0; // -0.0 becomes 0
  });
}

/** Check the shape of an answer. A mistake here is an error and never a lost game. */
export function readProof(raw: unknown, time: ChallengeTime): Proof {
  if (!Array.isArray(raw)) {
    throw new Error('forge(oracle) must return a list of rounds. Put even a single round into a list.');
  }
  if (time === 'early-challenge' && raw.length !== EARLY_ROUNDS) {
    throw new Error(`This exercise has ${EARLY_ROUNDS} rounds, but your list has ${raw.length}.`);
  }
  if (raw.length < 1 || raw.length > MAX_ROUNDS) {
    throw new Error(`A proof has 1 to ${MAX_ROUNDS} rounds, but your list has ${raw.length}.`);
  }
  const allowed = time === 'early-challenge' ? [EARLY_PARTIES] : PARTY_CHOICES;
  return raw.map((round: unknown, r) => {
    if (!Array.isArray(round) || !allowed.includes(round.length)) {
      throw new Error(`Round ${r + 1} must be a list with one (share, output) pair for each party: ${allowed.join(' or ')} pairs.`);
    }
    if (round.length !== (raw[0] as unknown[]).length) {
      throw new Error(`Every round needs the same number of parties, but round ${r + 1} has ${round.length} and round 1 has ${(raw[0] as unknown[]).length}.`);
    }
    return round.map((view: unknown, party) => {
      const where = `Round ${r + 1}, party ${party}`;
      if (!Array.isArray(view) || view.length !== 2) {
        throw new Error(`${where} must be a pair (share, output).`);
      }
      return {
        share: readNumbers(view[0], COLUMNS, `${where}: the share`),
        output: readNumbers(view[1], ROWS, `${where}: the output`),
      };
    });
  });
}

export interface CheatingProverOptions extends ProofRandomness {
  /** Fixed values for tests. Real games always make new ones. */
  readonly claim?: Statement;
  readonly announced?: readonly number[];
}

/** One fresh game for the browser Challenge. */
export async function createCheatingProverGame(
  time: ChallengeTime,
  options: CheatingProverOptions = {},
): Promise<StudentGame<Proof>> {
  const claim = options.claim ?? await falseClaim();
  const announced = time === 'early-challenge' ? options.announced ?? announceHiddenParties() : null;
  const { A, b, q } = claim;
  const info: WireValue = announced
    ? { A, b, q, parties: EARLY_PARTIES, rounds: EARLY_ROUNDS, hidden_parties: [...announced] }
    : { A, b, q };

  return createBudgetedGame<Proof>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: (raw) => readProof(raw, time),
    async judge(proof: Proof): Promise<KitJudgement> {
      const result = await evaluateProof(proof, claim, announced, options);
      return {
        won: result.won,
        ...explainProof(result, claim),
        record: {
          exercise: time,
          A,
          b,
          q,
          parties: proof[0]!.length,
          rounds: proof.length,
          returned_proof: proof.map((round) => round.map(({ share, output }) => [share, output])),
          hidden_parties: result.signature.hiddenParties,
          totals_of_the_outputs: result.totals.map((total) => [...total]),
          outputs_add_up_to_b: result.outputsAddUp,
          opened_parties_pass: result.openedPartiesPass,
          verifier_reason: result.reason,
        },
      };
    },
  });
}
