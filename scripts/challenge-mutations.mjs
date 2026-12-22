/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/cheating-prover.ts';
export const testFile = 'tests/cheating-prover.test.ts';

const contract = 'pins the sizes, the free info calls and the values that each exercise discloses';
const published = 'reproduces the commitments, roots, challenges and decisions that were computed outside this repository';
const claims = 'makes a new claim without a witness for every game';
const conditions = 'needs the right total and correct opened outputs, each on its own';
const rate = 'accepts one false output for exactly one choice of the hidden parties, and two false outputs never';
const announced = 'hides the announced parties in the first exercise, and announces new ones in every game';
const order = 'chooses the hidden parties of the second exercise after the commitments, with new randomness';
const words = 'names the first thing that went wrong in plain words';
const shape = 'refuses every answer of the wrong shape or with a wrong number';
const misuse = 'stops the game on an argument to info(), too many calls or a wrong answer for this exercise';
const record = 'records the proof, the hidden parties and both decisions';

export const mutations = [
  // The two win conditions, each removed or loosened on its own.
  { name: 'the total is dropped from the win', owner: conditions,
    before: 'won: outputsAddUp && openedPartiesPass,', after: 'won: openedPartiesPass,' },
  { name: 'the opened parties are dropped from the win', owner: conditions,
    before: 'won: outputsAddUp && openedPartiesPass,', after: 'won: outputsAddUp,' },
  { name: 'one round with the right total is enough', owner: conditions,
    before: 'const outputsAddUp = totals.every(', after: 'const outputsAddUp = totals.some(' },
  { name: 'the decision of verify() is ignored', owner: conditions,
    before: 'const openedPartiesPass = valid;', after: 'const openedPartiesPass = valid || failureReason !== undefined;' },
  { name: 'only the first number of a total is compared', owner: conditions,
    before: 'left.length === right.length && left.every((value, index) => value === right[index]);',
    after: 'left.length === right.length && left.slice(0, right.length === 3 ? 2 : right.length).every((value, index) => value === right[index]);' },
  { name: 'the totals are not reduced mod q', owner: published,
    before: 'sum + output[row]!, 0) % q));', after: 'sum + output[row]!, 0)));' },

  // The commitments and the verifier's choice.
  { name: 'the output is left out of the commitment', owner: published,
    before: 'commit(Uint8Array.from([...share, ...output]), salts', after: 'commit(Uint8Array.from([...share, ...output.map(() => 0)]), salts' },
  { name: 'the Merkle roots are left out of the challenge', owner: published,
    before: '[message, ...merkleRoots].flatMap', after: '[message].flatMap' },
  { name: 'the verifier takes the hidden party from another byte', owner: published,
    before: 'challenge[r]! % parties', after: 'challenge[r + 1]! % parties' },
  { name: 'the last party is never hidden', owner: order,
    before: 'challenge[r]! % parties', after: 'challenge[r]! % (parties - 1 || 1)' },
  { name: 'the message is drawn before the commitments', owner: order,
    before: '  const parties = proof[0]!.length;\n  const salts', after: '  const parties = proof[0]!.length;\n  const early = random.message?.();\n  if (early) random = { ...random, message: () => early };\n  const salts' },
  { name: 'the message is the same in every game', owner: order,
    before: '?? randomBytes(16);', after: '?? new Uint8Array(16);' },
  { name: 'the message is shorter', owner: order,
    before: '?? randomBytes(16);', after: '?? randomBytes(1);' },
  { name: 'the salts of a test are ignored', owner: published,
    before: 'random.salt?.(r, party)', after: 'random.salt && undefined' },
  { name: 'the salts are the same in every game', owner: order,
    before: 'random.salt?.(r, party)', after: 'random.salt?.(r, party) ?? new Uint8Array(16)' },
  { name: 'the announced parties are not the hidden ones', owner: announced,
    before: 'if (announced && !sameNumbers(announced, hiddenParties)) continue;', after: 'if (announced && announced.length !== hiddenParties.length) continue;' },

  // What each game hands out.
  { name: 'a claim with a witness is used', owner: claims,
    before: 'if (hasNoWitness(claim)) return claim;', after: 'if (claim.b.length === ROWS) return claim;' },
  { name: 'the determinant has a wrong sign', owner: claims,
    before: 'r[0]! * minor(1, 2) - r[1]! * minor(0, 2)', after: 'r[0]! * minor(1, 2) + r[1]! * minor(0, 2)' },
  { name: 'the determinant is not reduced mod q', owner: claims,
    before: 'r[2]! * minor(0, 1)) % q !== 0;', after: 'r[2]! * minor(0, 1)) + 0 * q !== 0;' },
  { name: 'every game has the same claim', owner: claims,
    before: 'options.claim ?? await falseClaim();', after: 'options.claim ?? { A: [[1, 2], [4, 5], [7, 8]], b: [3, 9, 16], q: FIELD };' },
  { name: 'the announced parties are always the same', owner: announced,
    before: '(byte) => byte % EARLY_PARTIES);', after: '(_, round) => round % EARLY_PARTIES);' },
  { name: 'the first exercise does not hide what it announces', owner: announced,
    before: 'await evaluateProof(proof, claim, announced, options);', after: 'await evaluateProof(proof, claim, null, options);' },
  { name: 'the second exercise announces the hidden parties too', owner: contract,
    before: "const announced = time === 'early-challenge' ? options.announced ?? announceHiddenParties() : null;",
    after: 'const announced = options.announced ?? announceHiddenParties();' },
  { name: 'the target b is withheld', owner: contract,
    before: "    : { A, b, q };", after: "    : { A, b: [], q };" },
  { name: 'the matrix A is withheld', owner: contract,
    before: "    : { A, b, q };", after: "    : { A: [], b, q };" },
  { name: 'another modulus is disclosed', owner: contract,
    before: "    : { A, b, q };", after: "    : { A, b, q: q - 1 };" },
  { name: 'the first exercise discloses another target than it judges', owner: contract,
    before: '? { A, b, q, parties: EARLY_PARTIES', after: '? { A, b: [...b].reverse(), q, parties: EARLY_PARTIES' },
  { name: 'the first exercise withholds the hidden parties', owner: contract,
    before: 'hidden_parties: [...announced] }', after: 'hidden_parties: [] }' },
  { name: 'the first exercise states a wrong number of parties', owner: contract,
    before: 'parties: EARLY_PARTIES, rounds: EARLY_ROUNDS, hidden', after: 'parties: EARLY_ROUNDS, rounds: EARLY_ROUNDS, hidden' },
  { name: 'the first exercise states a wrong number of rounds', owner: contract,
    before: 'parties: EARLY_PARTIES, rounds: EARLY_ROUNDS, hidden', after: 'parties: EARLY_PARTIES, rounds: EARLY_PARTIES, hidden' },

  // The public numbers.
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;', after: 'export const INFO_LIMIT = 9;' },
  { name: 'the free calls are not limited to INFO_LIMIT', owner: misuse,
    before: 'publicLimit: INFO_LIMIT,', after: 'publicLimit: INFO_LIMIT * 4,' },
  { name: 'another number of parties in the first exercise', owner: contract,
    before: 'export const EARLY_PARTIES = 4;', after: 'export const EARLY_PARTIES = 2;' },
  { name: 'fewer rounds in the first exercise', owner: contract,
    before: 'export const EARLY_ROUNDS = 3;', after: 'export const EARLY_ROUNDS = 1;' },
  { name: 'one party alone is allowed', owner: contract,
    before: '= [2, 4, 8];', after: '= [1, 2, 4, 8];' },
  { name: 'more rounds than the page says', owner: contract,
    before: 'export const MAX_ROUNDS = 4;', after: 'export const MAX_ROUNDS = 8;' },
  { name: 'another field', owner: contract,
    before: 'export const FIELD = 251;', after: 'export const FIELD = 101;' },

  // Reading an answer.
  { name: 'an answer that is not a list is read further', owner: shape,
    before: "if (!Array.isArray(raw)) {\n    throw new Error('forge", after: "if (raw === null) {\n    throw new Error('forge" },
  { name: 'the first exercise accepts a proof with fewer rounds', owner: shape,
    before: "if (time === 'early-challenge' && raw.length !== EARLY_ROUNDS) {", after: "if (time === 'early-challenge' && raw.length > EARLY_ROUNDS) {" },
  { name: 'both exercises use the rules of the second one', owner: misuse,
    before: 'parseResult: (raw) => readProof(raw, time),', after: "parseResult: (raw) => readProof(raw, 'late-challenge')," },
  { name: 'a proof without rounds is allowed', owner: shape,
    before: 'if (raw.length < 1 || raw.length > MAX_ROUNDS) {', after: 'if (raw.length > MAX_ROUNDS) {' },
  { name: 'any number of rounds is allowed', owner: shape,
    before: 'if (raw.length < 1 || raw.length > MAX_ROUNDS) {', after: 'if (raw.length < 1) {' },
  { name: 'the first exercise accepts other numbers of parties', owner: shape,
    before: "time === 'early-challenge' ? [EARLY_PARTIES] : PARTY_CHOICES;", after: 'PARTY_CHOICES;' },
  { name: 'any number of parties is allowed', owner: shape,
    before: '|| !allowed.includes(round.length)) {', after: ') {' },
  { name: 'the rounds may have different sizes', owner: shape,
    before: 'if (round.length !== (raw[0] as unknown[]).length) {', after: 'if (round.length < (raw[0] as unknown[]).length && r > MAX_ROUNDS) {' },
  { name: 'a party may have a third value', owner: shape,
    before: 'if (!Array.isArray(view) || view.length !== 2) {', after: 'if (!Array.isArray(view) || view.length < 2) {' },
  { name: 'the list of a share or output may be longer', owner: shape,
    before: 'if (!Array.isArray(raw) || raw.length !== count) {', after: 'if (!Array.isArray(raw) || raw.length < count) {' },
  { name: 'numbers of 251 and more are allowed', owner: shape,
    before: '|| value < 0 || value >= FIELD) {', after: '|| value < 0) {' },
  { name: 'numbers below zero are allowed', owner: shape,
    before: '|| value < 0 || value >= FIELD) {', after: '|| value >= FIELD) {' },
  { name: 'fractions are allowed', owner: shape,
    before: "|| !Number.isInteger(value) || value < 0", after: '|| Number.isNaN(value) || value < 0' },
  { name: 'an argument to info() is ignored', owner: misuse,
    before: 'if (!empty) throw new Error', after: 'if (false as boolean) throw new Error' },

  // What the student reads afterwards.
  { name: 'the wrong round is named for a wrong total', owner: words,
    before: '`In round ${r + 1} the outputs', after: '`In round ${r} the outputs' },
  { name: 'the hidden party is named with the wrong round', owner: words,
    before: '`party ${party} in round ${r + 1}`', after: '`party ${party} in round ${r}`' },
  { name: 'the opened parties are explained before the total', owner: words,
    before: 'if (!result.outputsAddUp) {', after: 'if (!result.outputsAddUp && result.openedPartiesPass) {' },
  { name: 'the reason of the verifier is left out', owner: words,
    before: 'gave this reason: ${result.reason}.', after: 'gave no reason.' },
  { name: 'the record has the other decision for the total', owner: record,
    before: 'outputs_add_up_to_b: result.outputsAddUp,', after: 'outputs_add_up_to_b: result.won,' },
  { name: 'the record has the other decision for the opened parties', owner: record,
    before: 'opened_parties_pass: result.openedPartiesPass,', after: 'opened_parties_pass: result.won,' },
];
