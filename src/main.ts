import './style.css';
import {
  bytesToHex,
  commit,
  hexToBytes,
  merkleProof,
  reconstructSecret,
  shareSecret,
  verifyMerkleProof,
} from './sharing';
import {
  attemptForgery,
  generateStatement,
  mpcRound,
  sign,
  statementFromWitness,
  type MPCParams,
  type Statement,
} from './mpcith';
import {
  estimateSignatureSize,
  perkEquationHolds,
  perkKeyGen,
  perkSign,
  perkVerify,
  type PERKKeyPair,
  type PERKParams,
} from './perk';
import { mountCheatingProverChallenge } from './student-challenge';

const appRoot = document.querySelector<HTMLDivElement>('#app');
if (!appRoot) {
  throw new Error('Missing #app root');
}
const app = appRoot;

const encoder = new TextEncoder();

/**
 * Push a message to the persistent screen-reader live region declared in
 * index.html. It lives outside #app so it survives the full re-render and can
 * reliably announce status changes (WCAG 4.1.3 Status Messages).
 */
function announce(message: string): void {
  const live = document.getElementById('sr-live');
  if (!live) {
    return;
  }
  // Clearing first guarantees identical consecutive messages re-announce.
  live.textContent = '';
  window.setTimeout(() => {
    live.textContent = message;
  }, 50);
}

/** Escape user-controlled text before interpolating into innerHTML. */
function esc(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

interface Exhibit2State {
  secretHex: string;
  N: number;
  q: number;
  shares: Uint8Array[];
  statement: Statement | null;
  witness: number[] | null;
  round: Awaited<ReturnType<typeof mpcRound>> | null;
  hiddenParty: number | null;
  verificationText: string;
  // Zero-knowledge panel: filled after a successful Verify so the learner can
  // try (and fail) to pin down the missing share.
  zk: {
    hiddenParty: number;
    // The output the sealed party MUST contribute, pinned by b − Σ(revealed
    // outputs). This value is DETERMINED — every valid transcript agrees on it.
    requiredOutput: number[];
    // The A matrix + revealed-output sum, kept so the slider can recompute each
    // candidate's A·share and compare it to requiredOutput live.
    A: number[][];
    q: number;
    trueShare: number[];
    // A short list of candidate shares (true one first, then decoys). Only the
    // candidate whose A·share === requiredOutput is "consistent" — that is the
    // output constraint alone may or may not determine the share.
    candidates: Array<{ share: number[]; output: number[]; matches: boolean }>;
    // Slider position over candidate edits of the hidden share that
    // keep displayed opened-share bytes fixed; full transcripts are not rebuilt.
    sliderShare: number[];
    sliderPos: number;
  } | null;
}

const exhibit2State: Exhibit2State = {
  secretHex: '2a',
  N: 4,
  q: 251,
  shares: [],
  statement: null,
  witness: null,
  round: null,
  hiddenParty: null,
  verificationText: '',
  zk: null,
};

// ── Exhibit 2b: soundness experiment (cheating prover) ──────────────────────
interface CheatState {
  N: number;
  tau: number;
  corruptParty: number;
  trials: number;
  caught: number;
  slipped: number;
  lastOutcome: string;
  /** Why the verifier rejected the most recent caught forgery, verbatim. */
  lastFailureReason: string;
}

const cheatState: CheatState = {
  N: 4,
  tau: 1,
  corruptParty: 0,
  trials: 0,
  caught: 0,
  slipped: 0,
  lastOutcome: '',
  lastFailureReason: '',
};

const fsParams: MPCParams = { N: 8, tau: 4, q: 251 };
let fsStatement: Statement | null = null;
let fsWitness: number[] | null = null;
let fsMessage = 'Authenticated by Paul Clark, LCPL';
const fsThreadedMessage = 'Signed straight from my Exhibit 2 round';
let fsSignatureTrace = '';
let fsHidden: number[] = [];
let fsChallengeHex = '';
// When the learner clicks "Sign this round" in Exhibit 2, we thread the EXACT
// secret/N/A/b they built into Exhibit 3, with fresh committed signing rounds. `fsThreaded` records the params used for that run so the
// side-by-side panel can label it as "your round from Exhibit 2".
interface ThreadedRound {
  secretHex: string;
  N: number;
  tau: number;
  q: number;
  b: number[];
  // The interactive single-round hidden party the learner saw in Exhibit 2 (if
  // they ran Challenge), so the side-by-side can point at the same statement.
  interactiveHidden: number | null;
}
let fsThreaded: ThreadedRound | null = null;
// Challenge digest + hidden-party assignment BEFORE the last "Modify Message",
// so the exhibit can diff message -> challenge -> which views get opened.
let fsPrevChallengeHex = '';
let fsPrevHidden: number[] = [];
let fsPrevMessage = '';

const perkParams: PERKParams = { n: 8, m: 4, q: 251, N: 8, tau: 4 };
let perkKeypair: PERKKeyPair | null = null;
let perkMessage = 'Toy PERK signature demo';
let perkSignatureBytes: Uint8Array | null = null;
let perkVerifyText = 'No signature generated yet.';
let perkShowPrivate = false;

let cardShares: number[] = [];
let cardChallenge = 0;

function randomInt(maxExclusive: number): number {
  const sample = new Uint8Array(1);
  const limit = 256 - (256 % maxExclusive);
  while (true) {
    crypto.getRandomValues(sample);
    if (sample[0] < limit) {
      return sample[0] % maxExclusive;
    }
  }
}

function xorThreeCardGame(secret: number): void {
  const a = randomInt(256);
  const b = randomInt(256);
  const c = a ^ b ^ secret;
  cardShares = [a, b, c];
  cardChallenge = randomInt(3);
}

function mod(x: number, q: number): number {
  const r = x % q;
  return r < 0 ? r + q : r;
}

function matVec(A: number[][], x: number[], q: number): number[] {
  return A.map((row) => {
    let acc = 0;
    for (let i = 0; i < row.length; i += 1) {
      acc = mod(acc + row[i] * x[i], q);
    }
    return acc;
  });
}

function vecEqual(a: number[], b: number[]): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/**
 * Changing N or q invalidates any previously committed round (its party count
 * and field no longer match the controls). Clear it so a later Challenge/Verify
 * can never index past the stale arrays.
 */
function resetExhibit2Round(message: string): void {
  exhibit2State.round = null;
  exhibit2State.hiddenParty = null;
  exhibit2State.zk = null;
  exhibit2State.verificationText = message;
}

/**
 * Turn the learner's hex secret into a field-element witness for the A·x=b
 * statement. Each byte of the secret becomes one witness coordinate reduced
 * mod q, so the SAME secret they typed is what gets proven. (This is an honest
 * deterministic map, not a random re-roll: change the hex and the witness — and
 * therefore the public b — change with it.)
 */
function witnessFromSecret(secret: Uint8Array, q: number): number[] {
  const bytes = secret.length > 0 ? secret : Uint8Array.of(0);
  return Array.from(bytes, (byte) => byte % q);
}

async function splitSecretStep(): Promise<void> {
  const secret = hexToBytes(exhibit2State.secretHex);
  if (secret.length === 0) {
    throw new Error('Secret cannot be empty');
  }
  exhibit2State.shares = await shareSecret(secret, exhibit2State.N);
  exhibit2State.witness = witnessFromSecret(secret, exhibit2State.q);
  exhibit2State.statement = null;
  resetExhibit2Round('Shares generated. Run MPC next.');
}

async function runMPCStep(): Promise<void> {
  const secret = hexToBytes(exhibit2State.secretHex);
  if (secret.length === 0) {
    exhibit2State.verificationText = 'Type a hex secret and Split first.';
    return;
  }
  // Derive the witness from the learner's own secret so the party cards below
  // show shares of THEIR secret, not a fresh unrelated one.
  const witness = witnessFromSecret(secret, exhibit2State.q);
  exhibit2State.witness = witness;
  // A is a fresh random public matrix; b = A·witness is honestly published.
  exhibit2State.statement = await statementFromWitness(witness, 3, exhibit2State.q);
  exhibit2State.round = await mpcRound(exhibit2State.statement, witness, {
    N: exhibit2State.N,
    tau: 1,
    q: exhibit2State.q,
  });
  exhibit2State.hiddenParty = null;
  exhibit2State.zk = null;
  exhibit2State.verificationText =
    'MPC views committed: each party holds one additive share of YOUR witness. Trigger challenge.';
}

function challengeStep(): void {
  if (!exhibit2State.round) {
    exhibit2State.verificationText = 'Run MPC before challenge.';
    return;
  }
  exhibit2State.hiddenParty = randomInt(exhibit2State.N);
  exhibit2State.zk = null;
  exhibit2State.verificationText = `Challenge set: party ${exhibit2State.hiddenParty + 1} is hidden.`;
  announce(`Challenge selected. Party ${exhibit2State.hiddenParty + 1} is now hidden.`);
}

async function verifyStep(): Promise<void> {
  const round = exhibit2State.round;
  const statement = exhibit2State.statement;
  const hidden = exhibit2State.hiddenParty;
  if (!round || !statement || hidden === null) {
    exhibit2State.verificationText = 'Split, run MPC, and challenge first.';
    return;
  }

  const q = exhibit2State.q;
  const summed = new Array<number>(statement.b.length).fill(0);
  let checked = 0;

  // All-but-one opening: check every revealed view three ways.
  for (let i = 0; i < exhibit2State.N; i += 1) {
    if (i === hidden) {
      continue;
    }
    const view = round.views[i];

    // 1. Local consistency — the revealed output must equal A · share (mod q).
    if (!vecEqual(matVec(statement.A, view.share, q), view.output)) {
      exhibit2State.verificationText = `Verifier rejected: party ${i + 1} output ≠ A·share.`;
      exhibit2State.zk = null;
      return;
    }

    // 2. Commitment binding — re-commit share‖output under the revealed salt.
    const serialized = Uint8Array.from([...view.share, ...view.output]);
    const recommit = await commit(serialized, view.salt);
    if (bytesToHex(recommit.commitment) !== bytesToHex(round.commitments[i])) {
      exhibit2State.verificationText = `Verifier rejected: party ${i + 1} commitment mismatch.`;
      exhibit2State.zk = null;
      return;
    }

    // 3. Merkle membership — the commitment must be a leaf of the published root.
    const proof = await merkleProof(round.commitments, i);
    const inRoot = await verifyMerkleProof(round.commitments[i], i, proof.proof, round.merkleRoot);
    if (!inRoot) {
      exhibit2State.verificationText = `Verifier rejected: party ${i + 1} not under Merkle root.`;
      exhibit2State.zk = null;
      return;
    }

    for (let j = 0; j < summed.length; j += 1) {
      summed[j] = mod(summed[j] + view.output[j], q);
    }
    checked += 1;
  }

  exhibit2State.verificationText =
    `Verifier accepted all ${checked} revealed views — each commitment binds (SHA-256), sits under the ` +
    `Merkle root, and satisfies output = A·share. Party ${hidden + 1} stayed sealed, yet the proof holds. ` +
    `Open the "Can you recover the witness?" panel to inspect what is fixed and what the slider does not prove.`;

  // Inspect the fixed statement and opened shares, not a ZK simulator proof.
  // The hidden output is b - sum(opened outputs). A different hidden share
  // preserves it only along a kernel direction of A; arbitrary first-coordinate
  // edits generally change it. Original commitments/root are not regenerated.
  // The public statement itself can determine a witness in this toy relation.
  const requiredOutput = statement.b.map((value, i) => mod(value - summed[i], q));
  const trueHiddenShare = round.views[hidden].share;

  // Candidate table: the true share (which matches requiredOutput) plus two
  // random decoys (whose A·share almost surely does NOT match). Marking only the
  // matching one is the truthful fix — decoys are NOT "consistent", and the
  // learner can see exactly why: their output differs from the pinned output.
  const candidateShares: number[][] = [trueHiddenShare.slice()];
  for (let d = 0; d < 2; d += 1) {
    candidateShares.push(trueHiddenShare.map(() => randomInt(q)));
  }
  const candidates = candidateShares.map((share) => {
    const output = matVec(statement.A, share, q);
    return { share, output, matches: vecEqual(output, requiredOutput) };
  });

  exhibit2State.zk = {
    hiddenParty: hidden,
    requiredOutput,
    A: statement.A,
    q,
    trueShare: trueHiddenShare.slice(),
    candidates,
    // Slider starts on the true share (position 0 of a q-wide family).
    sliderShare: trueHiddenShare.slice(),
    sliderPos: 0,
  };
}

/**
 * A partial-view illustration: edit the candidate hidden share's coordinate 0.
 * Opened-share bytes remain fixed, but A*candidate generally differs from the
 * required hidden output. No alternate commitments, Merkle root or accepted
 * transcript are constructed. Even a kernel edit does not by itself preserve
 * committed view bytes or establish a zero-knowledge simulation proof.
 */
function zkSlide(pos: number): void {
  const zk = exhibit2State.zk;
  if (!zk) {
    return;
  }
  const delta = mod(pos, zk.q);
  const candidate = zk.trueShare.slice();
  candidate[0] = mod(candidate[0] + delta, zk.q);
  zk.sliderShare = candidate;
  zk.sliderPos = delta;
}

// ── Soundness experiment: play a cheating prover ────────────────────────────
/**
 * Play a cheating prover for real. Each attempt builds a full tampered
 * signature — an arbitrary non-witness split across N parties, with one
 * party's committed output altered so the published outputs still sum to b —
 * and runs the demo's own `verify` against it. Nothing here is a coin flip:
 * the challenge is Fiat-Shamir over the real Merkle roots, so the prover
 * cannot pick which party stays hidden, and "caught" means the verifier
 * actually rejected and said why.
 *
 * The forgery is accepted only when every round happens to hide the tampered
 * party, which is where (1/N)^tau comes from — measured, not asserted.
 */
async function runCheatBatch(batches: number): Promise<void> {
  const { N, tau } = cheatState;
  const corrupt = Math.min(cheatState.corruptParty, N - 1);
  cheatState.corruptParty = corrupt;

  const params: MPCParams = { N, tau, q: 251 };
  const { statement } = await generateStatement(4, 3, params.q);
  const message = encoder.encode('cheating-prover experiment');

  for (let t = 0; t < batches; t += 1) {
    const attempt = await attemptForgery(message, statement, params, corrupt);
    cheatState.trials += 1;
    if (attempt.accepted) {
      cheatState.slipped += 1;
      cheatState.lastFailureReason = '';
    } else {
      cheatState.caught += 1;
      cheatState.lastFailureReason = attempt.failureReason ?? '';
    }
  }

  const empirical = cheatState.trials > 0 ? cheatState.slipped / cheatState.trials : 0;
  const theoretical = Math.pow(1 / N, tau);
  cheatState.lastOutcome =
    `${cheatState.trials} forgery attempts against the real verifier: caught ${cheatState.caught}, accepted ${cheatState.slipped}. ` +
    `Empirical acceptance rate ${(empirical * 100).toFixed(2)}% vs theory (1/N)^τ = ${(theoretical * 100).toFixed(4)}%.` +
    (cheatState.lastFailureReason
      ? ` Last rejection: ${cheatState.lastFailureReason}.`
      : '');
  announce(cheatState.lastOutcome);
}

function resetCheat(): void {
  cheatState.trials = 0;
  cheatState.caught = 0;
  cheatState.slipped = 0;
  cheatState.lastOutcome = '';
  cheatState.lastFailureReason = '';
}

/**
 * Sign with Exhibit 3's own fresh 8-party / 4-round statement. Used by "Run
 * Fiat-Shamir" and "Modify Message". Signing over a fresh statement here is the
 * default standalone behavior; "Sign this round" (below) overrides it with the
 * learner's Exhibit-2 statement so the two exhibits share one artifact.
 */
async function runFiatShamirDemo(): Promise<void> {
  const generated = await generateStatement(4, 3, fsParams.q);
  fsStatement = generated.statement;
  fsWitness = generated.witness;
  fsParams.N = 8;
  fsParams.tau = 4;
  fsThreaded = null;
  await signWithFsState();
}

/** Sign fsStatement/fsWitness under fsParams with the current fsMessage. */
async function signWithFsState(): Promise<void> {
  if (!fsStatement || !fsWitness) {
    return;
  }
  const message = encoder.encode(fsMessage);
  const signed = await sign(message, fsStatement, fsWitness, fsParams);
  fsSignatureTrace = signed.challengeDerivation;
  fsHidden = signed.signature.hiddenParties;
  fsChallengeHex = bytesToHex(signed.signature.challenge);
}

/**
 * Thread the EXACT statement the learner built in Exhibit 2 into Exhibit 3.
 *
 * We reuse their secret → witness → (A, b) and their party count N, then run
 * τ = N−1 Fiat-Shamir rounds over that same statement. The learner watches the
 * fresh signing rounds' Merkle roots get hashed with the message into the
 * challenge, and the same kind of parties they hid by hand get hidden by the
 * hash. Nothing is faked: b is still A·x for THEIR x, and the challenge is the
 * real SHA-256(message ‖ roots).
 */
async function signThreadedRound(): Promise<void> {
  const secret = hexToBytes(exhibit2State.secretHex);
  if (secret.length === 0) {
    fsSignatureTrace = 'Type a hex secret in Exhibit 2 first, then Sign this round.';
    return;
  }
  const q = exhibit2State.q;
  const witness = witnessFromSecret(secret, q);
  // The SAME statement Exhibit 2 published — the banner below claims "same
  // public b", so it has to be the very A and b on screen above, not a freshly
  // drawn one. Only mint a new statement when Exhibit 2 has not published one
  // for this witness yet (MPC never run).
  const published = exhibit2State.statement;
  const reusable =
    published !== null &&
    published.q === q &&
    published.A.every((row) => row.length === witness.length) &&
    vecEqual(matVec(published.A, witness, q), published.b);
  const statement = reusable ? published : await statementFromWitness(witness, 3, q);
  fsStatement = statement;
  fsWitness = witness;
  fsParams.N = exhibit2State.N;
  fsParams.tau = Math.max(1, exhibit2State.N - 1);
  fsParams.q = q;
  fsMessage = fsThreadedMessage;
  fsPrevChallengeHex = '';
  fsPrevHidden = [];
  fsPrevMessage = '';
  fsThreaded = {
    secretHex: exhibit2State.secretHex,
    N: fsParams.N,
    tau: fsParams.tau,
    q,
    b: statement.b.slice(),
    interactiveHidden: exhibit2State.hiddenParty,
  };
  await signWithFsState();
  announce(
    `Signed your Exhibit 2 round: same secret, N=${fsParams.N}, ${fsParams.tau} Fiat-Shamir rounds. ` +
      `The challenge hash chose the hidden parties.`,
  );
}

async function runPerkKeygen(): Promise<void> {
  perkKeypair = await perkKeyGen(perkParams);
  perkSignatureBytes = null;
  perkVerifyText = 'Keypair generated. Ready to sign.';
}

async function runPerkSign(): Promise<void> {
  if (!perkKeypair) {
    await runPerkKeygen();
  }
  if (!perkKeypair) {
    return;
  }
  perkSignatureBytes = await perkSign(encoder.encode(perkMessage), perkKeypair, perkParams);
  const ok = await perkVerify(encoder.encode(perkMessage), perkKeypair.publicKey, perkSignatureBytes, perkParams);
  perkVerifyText = ok ? 'VALID signature.' : 'INVALID signature.';
}

async function runPerkVerify(): Promise<void> {
  if (!perkKeypair || !perkSignatureBytes) {
    perkVerifyText = 'Generate keypair and signature first.';
    render();
    return;
  }
  const ok = await perkVerify(encoder.encode(perkMessage), perkKeypair.publicKey, perkSignatureBytes, perkParams);
  perkVerifyText = ok ? 'VALID signature.' : 'INVALID signature.';
}

function renderPartyCards(): string {
  const cards: string[] = [];
  for (let i = 0; i < exhibit2State.N; i += 1) {
    const isHidden = exhibit2State.hiddenParty === i;
    const view = exhibit2State.round?.views[i];
    const commitment = exhibit2State.round?.commitments[i];
    const shareText = exhibit2State.shares[i] ? bytesToHex(exhibit2State.shares[i]) : 'pending';
    // While a party is hidden the verifier never sees its share/output — reflect
    // that honestly in the card instead of printing the sealed values.
    const outputText = view ? (isHidden ? 'sealed' : `[${view.output.join(', ')}]`) : 'pending';
    const witnessShareText = view ? (isHidden ? 'sealed' : `[${view.share.join(', ')}]`) : 'pending';
    const saltText = view ? `${bytesToHex(view.salt).slice(0, 8)}...` : 'pending';
    const commitmentText = commitment ? `${bytesToHex(commitment).slice(0, 12)}...` : 'pending';
    const label = isHidden ? 'HIDDEN' : 'ACTIVE';
    cards.push(`
      <article
        class="party-card ${isHidden ? 'hidden' : 'active'}"
        tabindex="0"
        aria-label="Party ${i + 1}, status ${label.toLowerCase()}"
      >
        <h4>Party ${i + 1}</h4>
        <p><strong>XOR share (byte):</strong> ${shareText}</p>
        <p><strong>Witness share (mod q):</strong> ${witnessShareText}</p>
        <p><strong>My output A·share:</strong> ${outputText}</p>
        <p><strong>Salt:</strong> ${saltText}</p>
        <p><strong>Commitment:</strong> <code class="commitment">${commitmentText}</code></p>
        <p class="status">Status: ● ${label}</p>
      </article>
    `);
  }
  return cards.join('');
}

function renderFlowBanner(): string {
  const secretBytes = (() => {
    try {
      return hexToBytes(exhibit2State.secretHex);
    } catch {
      return new Uint8Array();
    }
  })();
  const witness = secretBytes.length > 0 ? witnessFromSecret(secretBytes, exhibit2State.q) : null;
  const bText = exhibit2State.statement ? `[${exhibit2State.statement.b.join(', ')}]` : 'run MPC to publish b';
  return `
    <div class="flow-banner" role="group" aria-label="Secret flow through the demo">
      <span class="flow-step"><span class="flow-k">secret</span> <code>${esc(exhibit2State.secretHex || '∅')}</code></span>
      <span class="flow-arrow" aria-hidden="true">→</span>
      <span class="flow-step"><span class="flow-k">witness x</span> <code>${witness ? `[${witness.join(', ')}]` : '—'}</code></span>
      <span class="flow-arrow" aria-hidden="true">→</span>
      <span class="flow-step"><span class="flow-k">public b = A·x</span> <code>${bText}</code></span>
    </div>
    <p class="flow-note">
      Your secret is <strong>not</strong> discarded: each byte becomes one coordinate of the witness
      <span class="math">x</span>, a fresh random public matrix <span class="math">A</span> is drawn, and
      <span class="math">b = A·x</span> is published. The party cards below share <em>this</em>
      <span class="math">x</span> — change the hex and <span class="math">b</span> changes with it.
    </p>
  `;
}

function renderZkPanel(): string {
  const zk = exhibit2State.zk;
  if (!zk) {
    return `<p class="zk-empty">Run Split → MPC → Challenge → Verify, then a partial-view illustration appears here.</p>`;
  }
  const required = `[${zk.requiredOutput.join(', ')}]`;
  const rows = zk.candidates
    .map((c, idx) => {
      const isTrue = idx === 0;
      const label = isTrue ? 'the prover&rsquo;s real share' : `random guess #${idx}`;
      const verdict = c.matches
        ? `<span class="zk-match">● matches — output = ${required}</span>`
        : `<span class="zk-nomatch">● rejected — output = [${c.output.join(', ')}] ≠ ${esc(required)}</span>`;
      return `
        <tr class="${c.matches ? 'zk-row-match' : 'zk-row-nomatch'}">
          <td>${label}</td>
          <td><code>[${c.share.join(', ')}]</code></td>
          <td><code>[${c.output.join(', ')}]</code></td>
          <td>${verdict}</td>
        </tr>`;
    })
    .join('');

  const sliderOutput = matVec(zk.A, zk.sliderShare, zk.q);
  const sliderMatches = vecEqual(sliderOutput, zk.requiredOutput);

  return `
    <p>
      <strong>First, the honest part:</strong> the sealed party&rsquo;s <em>output</em> is <strong>not</strong>
      secret. Because every party&rsquo;s output sums to <span class="math">b</span>, the missing one is pinned:
      <span class="math">b − Σ(revealed outputs) = ${required}</span>. Anyone can compute it.
    </p>
    <p>
      So a random guess for the hidden <strong>share</strong> is easy to <em>reject</em>: just check whether its
      <span class="math">A·share</span> hits that required output. Only one candidate below does.
    </p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Candidate hidden shares checked against the required output">
      <table>
        <caption class="sr-only">Each candidate share, its A·share output, and whether it matches the required output</caption>
        <thead>
          <tr><th scope="col">Candidate share</th><th scope="col">Value</th><th scope="col">A·share</th><th scope="col">Required output ${esc(required)}?</th></tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
    <p class="zk-note">
      Which <strong>witness coordinate</strong> is possible depends on the public statement
      <span class="math">A·x = b</span>. Drag below to edit a candidate hidden share while
      holding the opened-share bytes fixed. This is a partial-view illustration,
      not another accepted transcript.
    </p>
    <div class="zk-slider">
      <label for="zk-share-slider">Suppose the prover&rsquo;s secret were different (Δ on coordinate 0):
        <span class="zk-delta">Δ = ${zk.sliderPos}</span>
      </label>
      <input id="zk-share-slider" type="range" min="0" max="${zk.q - 1}" value="${zk.sliderPos}"
             aria-describedby="zk-slider-readout" />
      <div id="zk-slider-readout" class="zk-slider-readout">
        <p class="zk-slider-line">
          <span class="zk-slider-k">sealed share becomes</span>
          <code>[${zk.sliderShare.join(', ')}]</code>
          ${zk.sliderPos === 0 ? '<span class="zk-tag-true">(the real one)</span>' : ''}
        </p>
        <p class="zk-slider-line">
          <span class="zk-slider-k">its output would be</span>
          <code>[${sliderOutput.join(', ')}]</code>
          ${sliderMatches ? '<span class="zk-match">● still hits b</span>' : '<span class="zk-nomatch">● a different b</span>'}
        </p>
        <p class="zk-slider-line zk-slider-fixed">
          <span class="zk-slider-k">opened-share bytes</span>
          <strong class="zk-fixed-val">unchanged</strong>
          <span class="zk-slider-note">— the ${exhibit2State.N - 1} opened shares stay fixed; this does not mean the full verifier transcript is unchanged.</span>
        </p>
      </div>
    </div>
    <p class="zk-note zk-punchline">
      The public statement and original commitments/Merkle root are <strong>not regenerated</strong>.
      A different hidden output fails the original statement. Only a kernel-direction change
      preserves <span class="math">A·x = b</span>; even then, edited share bytes generally
      require different commitments. These candidate edits are not accepted alternative
      transcripts and are <strong>not a zero-knowledge simulation proof</strong>.
      The public linear equation can itself determine the witness in this toy model.
    </p>
  `;
}

/**
 * When the learner clicked "Sign this round" in Exhibit 2, show — side by side —
 * the interactive transcript they built (one hand-picked hidden party) and the
 * Fiat-Shamir transcript for the SAME secret/N/A/b (hidden parties chosen by the
 * challenge hash). This makes "interactive identification becomes a signature"
 * one continuous artifact instead of two unrelated parameter sets.
 */
function renderThreadedBanner(): string {
  if (!fsThreaded) {
    return `<p class="thread-empty">Tip: in Exhibit 2, click <strong>Sign this round ↓</strong> to carry your exact
      secret, N, A and b down here and watch that statement be signed with fresh committed rounds.</p>`;
  }
  const t = fsThreaded;
  const interactiveHidden =
    t.interactiveHidden !== null ? `party ${t.interactiveHidden + 1}` : 'the party you challenged';
  const fsHiddenList = fsHidden.length > 0 ? fsHidden.map((h) => `party ${h + 1}`).join(', ') : '—';
  return `
    <div class="thread-banner" role="group" aria-label="One statement threaded from Exhibit 2 into Exhibit 3">
      <p class="thread-title">
        <strong>Your Exhibit 2 statement, now signed.</strong> Same secret <code>${esc(t.secretHex)}</code>,
        same <span class="math">N = ${t.N}</span>, same public <span class="math">b = [${t.b.join(', ')}]</span>.
      </p>
      <p>Fresh shares, salts and commitments are generated for the signing rounds; the interactive Merkle root is not reused.</p>
      <div class="thread-cols">
        <div class="thread-col">
          <h4>Interactive (Exhibit 2)</h4>
          <p>A live verifier flipped <strong>one</strong> coin and hid ${interactiveHidden}.</p>
          <p>You revealed the other <span class="math">${t.N - 1}</span> views; the verifier checked them by hand.</p>
        </div>
        <div class="thread-col">
          <h4>Fiat-Shamir (here)</h4>
          <p>No verifier. The challenge <em>is</em> <span class="math">SHA-256(message ‖ roots)</span>, run over
            <span class="math">τ = ${t.tau}</span> rounds.</p>
          <p>The hash picked the hidden parties: <strong>${fsHiddenList}</strong>. Change the message → the hash →
            those choices all move (see below).</p>
        </div>
      </div>
    </div>
  `;
}

/** Highlight bytes of `hex` that differ from `prevHex`, pairwise. */
function renderChallengeDiff(hex: string, prevHex: string): string {
  const out: string[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    const byte = hex.slice(i, i + 2);
    const prevByte = prevHex.slice(i, i + 2);
    const changed = prevHex.length > 0 && byte !== prevByte;
    out.push(changed ? `<mark class="byte-changed">${byte}</mark>` : `<span class="byte">${byte}</span>`);
  }
  return out.join('');
}

function renderFsDiff(): string {
  if (!fsChallengeHex) {
    return '';
  }
  const nowRow = `<p class="fs-diff-row"><span class="fs-diff-label">now</span> <code class="fs-hex">${renderChallengeDiff(fsChallengeHex, fsPrevChallengeHex)}</code></p>`;
  if (!fsPrevChallengeHex) {
    return `
      <div class="fs-diff">
        <p><strong>Challenge = SHA-256(message ‖ commitments)</strong></p>
        ${nowRow}
        <p class="fs-diff-hint">Click <strong>Modify Message</strong> to see the challenge — and which parties get hidden — flip.</p>
      </div>`;
  }
  const flips = fsHidden
    .map((h, r) => {
      const prev = fsPrevHidden[r];
      const changed = prev !== undefined && prev !== h;
      // Party numbers are 1-based everywhere on this page (the Exhibit 2 cards,
      // the challenge verdict, the threaded banner) — keep this list on the same
      // footing so the two panels never name the same party differently.
      return `<li>round ${r + 1}: party ${prev !== undefined ? prev + 1 : '?'} <span aria-hidden="true">→</span> <span class="${changed ? 'flip-changed' : ''}">party ${h + 1}</span>${changed ? ' <span class="flip-tag">changed</span>' : ''}</li>`;
    })
    .join('');
  return `
    <div class="fs-diff">
      <p><strong>Message changed → challenge digest changed → different parties hidden.</strong></p>
      <p class="fs-diff-row"><span class="fs-diff-label">before</span> <code class="fs-hex">${esc(fsPrevMessage)}</code></p>
      <p class="fs-diff-row"><span class="fs-diff-label">after</span> <code class="fs-hex">${esc(fsMessage)}</code></p>
      <p class="fs-diff-row"><span class="fs-diff-label">was</span> <code class="fs-hex">${renderChallengeDiff(fsPrevChallengeHex, fsPrevChallengeHex)}</code></p>
      ${nowRow}
      <p class="fs-diff-caption">Hidden-party assignment (highlighted = flipped by the new challenge):</p>
      <ul class="fs-flip-list">${flips}</ul>
    </div>`;
}

function renderPerkPermutation(): string {
  if (!perkKeypair) {
    return `<p class="perk-empty">Generate a keypair to see the permutation as a rearrangement.</p>`;
  }
  const { y } = perkKeypair.publicKey;
  const pi = perkKeypair.privateKey.pi;
  const x = perkKeypair.privateKey.x;
  const yBoxes = y
    .map((v, i) => `<div class="perm-box" role="listitem">y[${i}]<span class="perm-val">${v}</span></div>`)
    .join('');
  // x[i] = y[pi[i]] — draw where each x slot pulls from.
  const xBoxes = x
    .map((v, i) => {
      const from = pi[i];
      const reveal = perkShowPrivate
        ? `<span class="perm-from">← y[${from}]</span>`
        : `<span class="perm-from perm-hidden">← y[?]</span>`;
      return `<div class="perm-box perm-x ${perkShowPrivate ? 'perm-placed' : ''}" role="listitem">x[${i}]<span class="perm-val">${v}</span>${reveal}</div>`;
    })
    .join('');
  const arrows = perkShowPrivate
    ? pi.map((from, i) => `π: x[${i}] takes y[${from}]`).join(' · ')
    : 'π is sealed — reveal it to see which y-slot each x-slot pulls from.';
  const b = perkKeypair.publicKey.b;
  const check = perkEquationHolds(perkKeypair.publicKey, pi, perkParams.q);
  return `
    <div class="perm-viz">
      <p class="perm-label">public y (a fixed shuffle of the witness):</p>
      <div class="perm-row" role="list" aria-label="Public vector y">${yBoxes}</div>
      <p class="perm-arrows" aria-live="polite">${esc(arrows)}</p>
      <p class="perm-label">witness x = π(y) (the secret rearrangement):</p>
      <div class="perm-row" role="list" aria-label="Witness vector x equals pi applied to y">${xBoxes}</div>
      <p class="perm-eq">
        Then <span class="math">H·x = b</span> lands on the public target
        <code>[${b.join(', ')}]</code> ${check ? '<span class="ok">✓</span>' : ''}.
        Finding <span class="math">π</span> from <span class="math">H</span>, <span class="math">y</span>,
        <span class="math">b</span> alone is the hard <em>permuted-kernel problem</em>.
      </p>
    </div>
  `;
}

/**
 * The exhibit strip under the hero is a jump menu. The link of the exhibit being
 * read (the one crossing a line a third of the way down the window) carries
 * aria-current, which underlines its cell. render() rebuilds the strip, so the
 * links are looked up afresh each time.
 */
function markCurrentExhibit(): void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>('.exhibit-strip a.exhibit-strip-item'));
  const line = window.innerHeight / 3;
  const crossing = links.filter((link) => {
    const target = document.getElementById(link.hash.slice(1));
    if (!target) return false;
    const box = target.getBoundingClientRect();
    return box.top <= line && box.bottom > line;
  });
  // On a wide screen two exhibits share a row: the one the reader jumped to stands for it, else the first.
  const current = crossing.find((link) => link.hash === location.hash) ?? crossing[0] ?? null;
  for (const link of links) {
    if (link === current) link.setAttribute('aria-current', 'true');
    else link.removeAttribute('aria-current');
  }
}

let stripQueued = false;
function queueStripUpdate(): void {
  if (stripQueued) return;
  stripQueued = true;
  requestAnimationFrame(() => {
    stripQueued = false;
    markCurrentExhibit();
  });
}
window.addEventListener('scroll', queueStripUpdate, { passive: true });
window.addEventListener('resize', queueStripUpdate);
window.addEventListener('hashchange', queueStripUpdate);

function render(): void {
  // The whole #app is replaced on each render, which would drop keyboard focus
  // (e.g. mid-drag on the N slider). Capture the focused control and its caret
  // so we can restore them after the DOM is rebuilt (WCAG 2.4.3 Focus Order).
  const previousId =
    document.activeElement instanceof HTMLElement ? document.activeElement.id : '';
  let caret: number | null = null;
  try {
    const active = document.activeElement;
    if (active instanceof HTMLInputElement && active.type !== 'range') {
      caret = active.selectionStart;
    }
  } catch {
    caret = null;
  }

  const size = estimateSignatureSize(perkParams);

  const cardA = cardShares[0] ?? 17;
  const cardB = cardShares[1] ?? 63;
  const cardC = cardShares[2] ?? (17 ^ 63 ^ 42);
  const secret = cardA ^ cardB ^ cardC;
  const hiddenName = ['A', 'B', 'C'][cardChallenge] ?? 'A';

  const cheatN = cheatState.N;
  const cheatTheory = Math.pow(1 / cheatN, cheatState.tau);
  const cheatEmpirical = cheatState.trials > 0 ? cheatState.slipped / cheatState.trials : 0;

  app.innerHTML = `
    <header class="cl-hero">
      <div class="cl-hero-main">
        <h1 class="cl-hero-title">MPCitH</h1>
        <p class="cl-hero-sub">MPC-in-the-Head ZK signatures · Fiat-Shamir · toy PERK</p>
        <p class="cl-hero-desc">Simulates many parties inside one prover, commits to every party's view, then reveals all-but-one so you can watch a witness get proven — and Fiat-Shamir turn that proof into a signature.</p>
      </div>
      <aside class="cl-hero-why" aria-label="Why it matters">
        <span class="cl-hero-why-label">WHY IT MATTERS</span>
        <p class="cl-hero-why-text">Quantum computers exist today. Fault tolerance controls errors. Q-Day for signatures would mean a quantum computer could forge signatures under real public keys in a practical time. MPCitH builds a signature from a hash function plus one hard problem — syndrome decoding, permuted kernel, MQ — a post-quantum fallback whose assumptions differ from lattice schemes rather than being strictly weaker.</p>
      </aside>
    </header>
    <aside class="challenge-callout" aria-label="Student challenge"><a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a></aside>

    <nav class="exhibit-strip" aria-label="Exhibits">
      <ol role="list">
        <li><a class="exhibit-strip-item" href="#exhibit-1"><span class="exhibit-strip-num" aria-hidden="true">01</span> The Idea</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-2"><span class="exhibit-strip-num" aria-hidden="true">02</span> MPC Party Simulation</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-2b"><span class="exhibit-strip-num" aria-hidden="true">02b</span> Play a Cheating Prover</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-3"><span class="exhibit-strip-num" aria-hidden="true">03</span> Fiat-Shamir Signature</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-4"><span class="exhibit-strip-num" aria-hidden="true">04</span> Toy PERK</a></li>
        <li><a class="exhibit-strip-item" href="#exhibit-5"><span class="exhibit-strip-num" aria-hidden="true">05</span> Security Diversity</a></li>
        <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">06</span> Challenge</a></li>
      </ol>
    </nav>

    <main class="layout" id="main" tabindex="-1">
      <section class="panel" id="exhibit-1">
        <h2>Exhibit 1 — The Idea</h2>
        <p>
          You want to prove you know a secret. Normally: show the secret. That reveals it.
          MPC-in-the-Head simulates many parties inside one prover, commits to each view,
          then reveals all but one view for checking.
        </p>
        <div class="card-game">
          <div>
            <h3>Three-card analogy</h3>
            <p>SECRET: ${secret}</p>
            <p>Party A: ${cardA}</p>
            <p>Party B: ${cardB}</p>
            <p>Party C: ${cardC}</p>
            <p>Challenge: hide Party ${hiddenName}</p>
            <p class="sharing-bridge">
              Here the three shares combine with <strong>XOR</strong>. XOR is just
              <span class="math">+ mod 2</span> per bit — addition in <span class="math">GF(2)</span>.
              Exhibit 2 uses the same trick over a bigger group: <span class="math">+ mod q</span>.
              One idea, two groups.
            </p>
            <p>
              Cheating soundness: a single round catches a cheat with probability
              <span class="math">1&nbsp;&minus;&nbsp;1/N</span>; over
              <span class="math">&tau;</span> independent rounds a cheat slips through with only
              <span class="math">(1/N)<sup>&tau;</sup></span>. Exhibit 2 lets you <em>feel</em> that.
            </p>
          </div>
          <button id="reshuffle-cards" type="button" aria-label="Reshuffle three-card secret shares">Reshuffle Shares</button>
        </div>
      </section>

      <section class="panel" id="exhibit-2">
        <h2>Exhibit 2 — MPC Party Simulation</h2>
        <p class="exhibit-lead">
          Prove you know the <dfn class="gloss" title="The secret input you claim to know — here the vector x solving A·x = b.">witness</dfn>
          behind <span class="math">A·x = b</span> without revealing it: split <span class="math">x</span> across
          <span class="math">N</span> parties using
          <dfn class="gloss" title="Cut x into N random pieces that add up (mod q) to x. Any N−1 of them look completely random, so they leak nothing on their own.">additive secret sharing</dfn>,
          <dfn class="gloss" title="Publish a hiding hash of each party's data plus a random salt; you can open it later but cannot change it (see 'binding').">commit</dfn>
          each view, then reveal all but one — an
          <dfn class="gloss" title="The verifier picks one party to stay sealed and demands to see every OTHER party's view. A cheat in any opened party is caught.">all-but-one opening</dfn>.
        </p>
        <details class="linear-note">
          <summary>What does &ldquo;MPC&rdquo; really mean here? (read this — it prevents a common misconception)</summary>
          <div class="linear-note-body">
            <p>
              Be careful with the word <strong>MPC</strong>. In this exhibit the parties do <strong>not</strong>
              talk to each other and do <strong>not</strong> jointly compute anything nonlinear. Each party
              <span class="math">i</span> just applies the <em>same linear map</em> to its own share:
              <span class="math">out<sub>i</sub> = A·share<sub>i</sub></span>. Because the shares add up to
              <span class="math">x</span> and <span class="math">A</span> is linear,
              <span class="math">Σ out<sub>i</sub> = A·(Σ share<sub>i</sub>) = A·x = b</span> — the outputs sum to
              <span class="math">b</span> <em>for free</em>. No interaction, no correlated randomness, no
              &ldquo;gates&rdquo; are needed. This is the <strong>linear special case</strong>.
            </p>
            <p>
              Real MPC-in-the-Head earns its name when the checked relation is
              <strong>nonlinear</strong> (e.g. proving you know an AES key, or an <span class="math">x</span> with
              <span class="math">x<sub>i</sub>·x<sub>j</sub></span> terms). Then a party&rsquo;s output depends on
              <em>other</em> parties&rsquo; shares, so the simulated parties must exchange
              <dfn class="gloss" title="Shared random values, distributed via a seed tree, that let parties multiply secret-shared values without revealing them.">correlated randomness</dfn>
              (usually generated from a <strong>seed tree</strong>) to evaluate each multiplication. <em>That</em>
              machinery — not the addition you see here — is what makes MPCitH able to prove arbitrary
              computation, and why the general case is hard. This demo shows the honest skeleton; the nonlinear
              muscle is the same wrapper around a harder inner check.
            </p>
          </div>
        </details>
        ${renderFlowBanner()}
        <div class="controls">
          <label>Secret (hex)
            <input id="secret-hex" value="${esc(exhibit2State.secretHex)}" />
          </label>
          <label>N parties: <span id="n-value">${exhibit2State.N}</span>
            <input id="n-slider" type="range" min="2" max="8" value="${exhibit2State.N}" />
          </label>
          <label>Prime field q
            <select id="q-select">
              <option value="101" ${exhibit2State.q === 101 ? 'selected' : ''}>101</option>
              <option value="251" ${exhibit2State.q === 251 ? 'selected' : ''}>251</option>
            </select>
          </label>
        </div>
        <div class="button-row">
          <button id="split-secret" type="button" aria-label="Split secret into party shares">Split Secret</button>
          <button id="run-mpc" type="button" aria-label="Run MPC round">Run MPC</button>
          <button id="run-challenge" type="button" aria-label="Select hidden party challenge">Challenge</button>
          <button id="run-verify" type="button" aria-label="Verify revealed party views">Verify</button>
          <button id="sign-this-round" type="button" aria-label="Sign this round’s statement with fresh Fiat-Shamir rounds in Exhibit 3">Sign this round ↓</button>
        </div>
        <p class="challenge-arrow">⇢ Challenge picks one hidden party · <em>Sign this round</em> carries this exact secret, N, A and b into Exhibit 3</p>
        <div class="party-grid">
          ${renderPartyCards()}
        </div>
        <p class="verify-result" role="status" aria-live="polite">${esc(exhibit2State.verificationText)}</p>

        <details class="zk-details" ${exhibit2State.zk ? 'open' : ''}>
          <summary>Can you recover the witness? (partial-view illustration)</summary>
          <div class="zk-body">
            ${renderZkPanel()}
          </div>
        </details>
      </section>

      <section class="panel" id="exhibit-2b">
        <h2>Exhibit 2b — Play a Cheating Prover</h2>
        <p class="exhibit-lead">
          Suppose you <em>don't</em> know the witness. Each attempt below really builds a forged signature —
          an arbitrary non-witness split across the parties, with the party you pick having its committed
          output altered so the published outputs still sum to <span class="math">b</span> — and runs it
          through this page's own verifier. Fiat-Shamir derives the challenge from the real Merkle roots, so
          you cannot choose who stays hidden. You escape only if every round happens to hide your corrupted
          party; otherwise the verifier opens it, recomputes <span class="math">A&middot;share</span>, and
          rejects. Run many attempts and watch the catch rate settle on
          <span class="math">1&nbsp;&minus;&nbsp;(1/N)<sup>&tau;</sup></span>.
        </p>
        <div class="controls">
          <label>N parties: <span id="cheat-n-value">${cheatState.N}</span>
            <input id="cheat-n" type="range" min="2" max="8" value="${cheatState.N}" />
          </label>
          <label>&tau; rounds: <span id="cheat-tau-value">${cheatState.tau}</span>
            <input id="cheat-tau" type="range" min="1" max="8" value="${cheatState.tau}" />
          </label>
          <label>Corrupt party #: <span id="cheat-party-value">${Math.min(cheatState.corruptParty, cheatState.N - 1) + 1}</span>
            <input id="cheat-party" type="range" min="0" max="${cheatState.N - 1}" value="${Math.min(cheatState.corruptParty, cheatState.N - 1)}" />
          </label>
        </div>
        <div class="button-row">
          <button id="cheat-once" type="button" aria-label="Run one cheating attempt">Cheat once</button>
          <button id="cheat-100" type="button" aria-label="Run 100 cheating attempts">Run 100</button>
          <button id="cheat-reset" type="button" aria-label="Reset cheating tally">Reset</button>
        </div>
        <div class="tally" aria-hidden="true">
          <div class="tally-bar">
            <div class="tally-caught" style="flex: ${cheatState.caught}"></div>
            <div class="tally-slipped" style="flex: ${cheatState.slipped}"></div>
          </div>
          <div class="tally-legend">
            <span><span class="swatch caught"></span> rejected by the verifier ${cheatState.caught}</span>
            <span><span class="swatch slipped"></span> forgery accepted ${cheatState.slipped}</span>
          </div>
        </div>
        <p class="cheat-stat">
          Theory: a cheat slips through with <span class="math">(1/N)<sup>&tau;</sup> = (1/${cheatN})<sup>${cheatState.tau}</sup>
          = ${(cheatTheory * 100).toFixed(4)}%</span>.
          ${cheatState.trials > 0 ? `Empirical so far: <strong>${(cheatEmpirical * 100).toFixed(2)}%</strong> over ${cheatState.trials} attempts.` : 'Run some attempts to compare.'}
        </p>
        <p class="cheat-result" role="status" aria-live="polite">${esc(cheatState.lastOutcome)}</p>
      </section>

      <section class="panel" id="exhibit-3">
        <h2>Exhibit 3 — Fiat-Shamir Signature</h2>
        <p class="exhibit-lead">
          The interactive protocol needs a live verifier to send the challenge. Fiat-Shamir replaces that
          verifier with a hash: <span class="math">e = SHA-256(message ‖ commitments)</span>. Same round — now
          non-interactive, and message-bound, so it is a <em>signature</em>.
        </p>
        ${renderThreadedBanner()}
        <label>Message
          <input id="fs-message" value="${esc(fsMessage)}" />
        </label>
        <div class="button-row">
          <button id="run-fs" type="button" aria-label="Run Fiat Shamir signature derivation">Run Fiat-Shamir</button>
          <button id="tamper-fs" type="button" aria-label="Modify message and recompute challenge">Modify Message</button>
        </div>
        <div class="columns">
          <div>
            <h3>Interactive</h3>
            <pre tabindex="0" role="region" aria-label="Interactive protocol pseudocode">Prover -> Commit(views)
Verifier -> Challenge e
Prover -> Reveal all except e</pre>
          </div>
          <div>
            <h3>Fiat-Shamir</h3>
            <pre tabindex="0" role="region" aria-label="Fiat-Shamir pseudocode">e = SHA-256(message || commitments)
Signature = (roots, e, responses)
Verifier recomputes e and checks consistency</pre>
          </div>
        </div>
        ${renderFsDiff()}
        <p>Hidden parties per round: ${fsHidden.length > 0 ? fsHidden.map((h) => `party ${h + 1}`).join(', ') : 'not generated'}</p>
        <pre class="trace" tabindex="0" role="region" aria-label="Challenge derivation trace">${esc(fsSignatureTrace || 'Run the demo to show challenge derivation.')}</pre>
      </section>

      <section class="panel" id="exhibit-4">
        <h2>Exhibit 4 — Toy PERK</h2>
        <p class="wrapper-bridge">
          <strong>Why a second problem?</strong> Everything above — commit each party&rsquo;s view, open
          all-but-one, Fiat-Shamir the challenge — is a <em>wrapper</em>. It does not care what the hidden
          statement is. Here we swap the linear <span class="math">A·x = b</span> for the
          <dfn class="gloss" title="Given H, y and b, find a permutation π with H·π(y)=b. No known efficient algorithm; the secret is purely an ordering.">permuted-kernel problem</dfn>
          and get a <em>different security assumption</em> from the <strong>same machinery</strong>. That is the
          real structural insight: MPCitH is a compiler, not one scheme (Exhibit 5 lists what else you can plug in).
        </p>
        <p>
          Toy PERK relation: find a permutation <span class="math">&pi;</span> such that
          <span class="math">H&nbsp;&middot;&nbsp;&pi;(y)&nbsp;=&nbsp;b&nbsp;(mod&nbsp;q)</span>.
          The secret is the <em>ordering</em> — <span class="math">&pi;</span> rearranges the public
          <span class="math">y</span> into the witness <span class="math">x</span>.
        </p>
        <div class="button-row">
          <button id="perk-keygen" type="button" aria-label="Generate toy PERK keypair">Generate PERK Keypair</button>
          <button id="perk-sign" type="button" aria-label="Sign message with toy PERK">Sign</button>
          <button id="perk-verify" type="button" aria-label="Verify toy PERK signature">Verify</button>
          <button id="perk-reveal" type="button" aria-label="Toggle visibility of private permutation">${perkShowPrivate ? 'Hide π' : 'Reveal π'}</button>
        </div>
        ${renderPerkPermutation()}
        <label>Message
          <input id="perk-message" value="${esc(perkMessage)}" />
        </label>
        <p>Signature status: <strong class="${perkVerifyText.includes('VALID') ? 'ok' : 'bad'}">${esc(perkVerifyText)}</strong></p>
        <p>Estimated signature size: ~${size.bytes} bytes</p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Signature size breakdown in bytes">
          <table>
            <caption class="sr-only">Toy PERK signature size breakdown</caption>
            <thead><tr><th scope="col">Component</th><th scope="col">Bytes</th></tr></thead>
            <tbody>
              <tr><td>Merkle roots</td><td>${size.breakdown.merkleRoots}</td></tr>
              <tr><td>Challenge</td><td>${size.breakdown.challenge}</td></tr>
              <tr><td>Revealed views</td><td>${size.breakdown.revealedViews}</td></tr>
              <tr><td>Merkle proofs</td><td>${size.breakdown.merkleProofs}</td></tr>
            </tbody>
          </table>
        </div>
      </section>

      <section class="panel" id="exhibit-5">
        <h2>Exhibit 5 — Security Diversity</h2>
        <aside class="callout" id="vole-leakage-research" aria-label="VOLE-in-the-Head implementation research">
          <strong>Physical leakage is a separate security question — October 18, 2026.</strong>
          <p><a href="https://eprint.iacr.org/2026/2519" target="_blank" rel="noopener noreferrer">Li et al., DPA-style Attacks on VOLE-in-the-Head Signature Schemes (ePrint 2026/2519)</a>
            is a preprint received October 17 and revised October 18. The authors report attacks on
            FAEST and SDitH that use leakage from sensitive VOLE intermediate values to recover the
            secret witness, enabling forgery. They validate the attacks with simulated leakage and
            power measurements on three ARM Cortex-M4 devices.</p>
          <p>The result requires power-leakage observations; it is not a public-key-only mathematical
            break. This toy PERK-style demo implements neither FAEST nor SDitH and does not reproduce
            the attacks. Its comparison of mathematical assumptions is not a claim of side-channel resistance.</p>
        </aside>

        <p>
          On May 14, 2026 NIST <a href="https://csrc.nist.gov/News/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc" target="_blank" rel="noopener noreferrer">advanced
          nine additional-signature candidates to Round 3</a>, including SDitH, MQOM, and FAEST; the Round 2
          MPC-in-the-Head candidates Mirath, PERK, and RYDE did not advance. None are standardized as of 2026.
          They are under active cryptanalysis. The rationale is
          <a href="https://doi.org/10.6028/NIST.IR.8610" target="_blank" rel="noopener noreferrer">NIST IR 8610</a>,
          whose Table 3 groups all three of FAEST, MQOM and SDitH under MPC-in-the-Head — FAEST by way of the
          VOLE-in-the-Head framework.
        </p>
        <div class="table-wrap" tabindex="0" role="region" aria-label="Signature size and security basis by scheme">
          <table>
            <caption class="sr-only">Signature size and security basis by scheme</caption>
            <thead>
              <tr><th scope="col">Scheme</th><th scope="col">Sig size</th><th scope="col">Security basis</th></tr>
            </thead>
            <tbody>
              <tr><td>ML-DSA-44</td><td>2,420 B</td><td>Lattice</td></tr>
              <tr><td>SLH-DSA-SHA2-128s</td><td>7,856 B</td><td>Hash</td></tr>
              <tr><td>PERK-1-Short</td><td>3.48 kB</td><td>Hash + PKP</td></tr>
              <tr><td>Mirath-1a-short</td><td>3,182 B</td><td>Hash + MinRank</td></tr>
              <tr><td>FAEST-128s</td><td>4,066 B</td><td>Hash + AES</td></tr>
            </tbody>
          </table>
        </div>
        <p>
          Tradeoff: MPCitH signatures are generally larger than ML-DSA, but avoid lattice structure and
          rely on hash commitments plus hard combinatorial statements.
        </p>
        <p>
          <strong>Standards reviewed November 15, 2026:</strong> the two standardized rows are named as
          their standards name them — ML-DSA-44 from
          <a href="https://doi.org/10.6028/NIST.FIPS.204" target="_blank" rel="noopener noreferrer">FIPS 204</a>
          Table 2, SLH-DSA-SHA2-128s from
          <a href="https://doi.org/10.6028/NIST.FIPS.205" target="_blank" rel="noopener noreferrer">FIPS 205</a>
          Table 2. FIPS 205 approves no parameter set called "SLH-DSA-128s": every one of its twelve names
          carries the hash family that instantiates it. SHA2 is named here because FIPS 205 Table 2 gives
          SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s the same 7,856-byte signature, so the size this row quotes
          cannot by itself say which family it was taken from.
        </p>
        <p>
          <strong>Sizes reviewed November 17, 2026:</strong> the three MPCitH rows are no longer estimates.
          Each names a parameter set from its scheme's own current specification and quotes that document's
          figure: <a href="https://pqc-perk.org/assets/downloads/perk-v2.2.0.pdf" target="_blank" rel="noopener noreferrer">PERK
          v2.2.0</a> (December 20, 2025) Table 5 gives PERK-1-Short 3.48 kB;
          <a href="https://pqc-mirath.org/assets/downloads/mirath_v2.1.0.pdf" target="_blank" rel="noopener noreferrer">Mirath
          v2.1.0</a> (September 23, 2025) Table 8 gives Mirath-1a-short 3,182 B (the q=2 family, Table 9, is
          smaller again at 2,990 B); <a href="https://faest.info/faest-spec-v3.0.pdf" target="_blank" rel="noopener noreferrer">FAEST
          v3.0</a> (September 1, 2026) Table 9.3 gives FAEST-128s 4,066 B, down from 4,506 B in v2. The rounds
          differ: FAEST v3.0 is the Round 3 submission, while PERK and Mirath remain where
          <a href="https://csrc.nist.gov/projects/pqc-dig-sig/round-2-additional-signatures" target="_blank" rel="noopener noreferrer">NIST's
          Round 2 page</a> lists them and did not advance. No standard names any of these schemes, so these are
          submission-package names, not standardized parameter-set names.
        </p>
        <p>
          Cross-links: crypto-lab-sphincs-ledger, crypto-lab-dilithium-seal,
          crypto-lab-zk-proof-lab, crypto-lab-silent-tally.
        </p>
      </section>
    </main>

  `;

  const cardBtn = document.querySelector<HTMLButtonElement>('#reshuffle-cards');
  cardBtn?.addEventListener('click', () => {
    xorThreeCardGame(42);
    render();
  });

  const secretInput = document.querySelector<HTMLInputElement>('#secret-hex');
  secretInput?.addEventListener('input', () => {
    const next = secretInput.value.trim();
    const changed = next !== exhibit2State.secretHex;
    exhibit2State.secretHex = next;
    // A published b is A·x for the OLD witness. Leaving it on the flow banner
    // beside the NEW witness would print "b = A·x" for an x it was never
    // computed from — and the committed party cards would hold the old shares.
    if (changed && (exhibit2State.statement || exhibit2State.round)) {
      exhibit2State.statement = null;
      resetExhibit2Round('Secret changed. Split and run MPC again.');
    }
    // Keep the flow banner live as the learner types.
    render();
  });

  const slider = document.querySelector<HTMLInputElement>('#n-slider');
  slider?.addEventListener('input', () => {
    exhibit2State.N = Number.parseInt(slider.value, 10);
    if (exhibit2State.round) {
      resetExhibit2Round('Party count changed. Run MPC again.');
    }
    render();
  });

  const qSelect = document.querySelector<HTMLSelectElement>('#q-select');
  qSelect?.addEventListener('change', () => {
    exhibit2State.q = Number.parseInt(qSelect.value, 10);
    resetExhibit2Round('Field q changed. Run MPC again.');
    render();
  });

  const splitBtn = document.querySelector<HTMLButtonElement>('#split-secret');
  splitBtn?.addEventListener('click', async () => {
    try {
      await splitSecretStep();
      const full = reconstructSecret(exhibit2State.shares);
      exhibit2State.verificationText = `Split complete: ${exhibit2State.N} XOR shares reconstruct to ${bytesToHex(full)}. Run MPC to prove knowledge of this witness.`;
    } catch (error) {
      exhibit2State.verificationText = error instanceof Error ? error.message : 'Split error';
    }
    announce(exhibit2State.verificationText);
    render();
  });

  const runMpcBtn = document.querySelector<HTMLButtonElement>('#run-mpc');
  runMpcBtn?.addEventListener('click', async () => {
    await runMPCStep();
    announce(exhibit2State.verificationText);
    render();
  });

  const challengeBtn = document.querySelector<HTMLButtonElement>('#run-challenge');
  challengeBtn?.addEventListener('click', () => {
    challengeStep();
    render();
  });

  const verifyBtn = document.querySelector<HTMLButtonElement>('#run-verify');
  verifyBtn?.addEventListener('click', async () => {
    await verifyStep();
    announce(exhibit2State.verificationText);
    render();
  });

  const zkSlider = document.querySelector<HTMLInputElement>('#zk-share-slider');
  zkSlider?.addEventListener('input', () => {
    zkSlide(Number.parseInt(zkSlider.value, 10));
    render();
  });

  const signRoundBtn = document.querySelector<HTMLButtonElement>('#sign-this-round');
  signRoundBtn?.addEventListener('click', async () => {
    await signThreadedRound();
    render();
    // Bring the freshly-signed round into view so the transform is visible.
    document.querySelector('.thread-banner')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  });

  // ── Exhibit 2b cheating controls ─────────────────────────────────────────
  const cheatNSlider = document.querySelector<HTMLInputElement>('#cheat-n');
  cheatNSlider?.addEventListener('input', () => {
    cheatState.N = Number.parseInt(cheatNSlider.value, 10);
    if (cheatState.corruptParty > cheatState.N - 1) {
      cheatState.corruptParty = cheatState.N - 1;
    }
    resetCheat();
    render();
  });

  const cheatTauSlider = document.querySelector<HTMLInputElement>('#cheat-tau');
  cheatTauSlider?.addEventListener('input', () => {
    cheatState.tau = Number.parseInt(cheatTauSlider.value, 10);
    resetCheat();
    render();
  });

  const cheatPartySlider = document.querySelector<HTMLInputElement>('#cheat-party');
  cheatPartySlider?.addEventListener('input', () => {
    cheatState.corruptParty = Number.parseInt(cheatPartySlider.value, 10);
    render();
  });

  const cheatOnceBtn = document.querySelector<HTMLButtonElement>('#cheat-once');
  cheatOnceBtn?.addEventListener('click', () => {
    void runCheatBatch(1).then(render);
  });

  const cheat100Btn = document.querySelector<HTMLButtonElement>('#cheat-100');
  cheat100Btn?.addEventListener('click', () => {
    void runCheatBatch(100).then(render);
  });

  const cheatResetBtn = document.querySelector<HTMLButtonElement>('#cheat-reset');
  cheatResetBtn?.addEventListener('click', () => {
    resetCheat();
    render();
  });

  const fsInput = document.querySelector<HTMLInputElement>('#fs-message');
  fsInput?.addEventListener('input', () => {
    fsMessage = fsInput.value;
  });

  const fsBtn = document.querySelector<HTMLButtonElement>('#run-fs');
  fsBtn?.addEventListener('click', async () => {
    // A fresh run establishes the baseline; no diff yet.
    fsPrevChallengeHex = '';
    fsPrevHidden = [];
    fsPrevMessage = '';
    await runFiatShamirDemo();
    render();
  });

  const tamperBtn = document.querySelector<HTMLButtonElement>('#tamper-fs');
  tamperBtn?.addEventListener('click', async () => {
    // Snapshot the current challenge + hidden assignment so we can diff after
    // the message change flips them (message -> challenge -> which views open).
    fsPrevChallengeHex = fsChallengeHex;
    fsPrevHidden = fsHidden.slice();
    fsPrevMessage = fsMessage;
    fsMessage = `${fsMessage} *`;
    if (!fsStatement || !fsWitness) {
      // Nothing signed yet — establish a baseline statement first.
      await runFiatShamirDemo();
    } else {
      // Re-sign the SAME statement (same A, b, N, τ) so the diff shows purely
      // message → challenge → hidden-party movement, not a new random round.
      await signWithFsState();
    }
    announce('Message modified. Challenge recomputed; hidden-party assignment updated.');
    render();
  });

  const perkMsgInput = document.querySelector<HTMLInputElement>('#perk-message');
  perkMsgInput?.addEventListener('input', () => {
    perkMessage = perkMsgInput.value;
  });

  const perkKeyBtn = document.querySelector<HTMLButtonElement>('#perk-keygen');
  perkKeyBtn?.addEventListener('click', async () => {
    await runPerkKeygen();
    render();
  });

  const perkSignBtn = document.querySelector<HTMLButtonElement>('#perk-sign');
  perkSignBtn?.addEventListener('click', async () => {
    await runPerkSign();
    announce(`Toy PERK: ${perkVerifyText}`);
    render();
  });

  const perkVerifyBtn = document.querySelector<HTMLButtonElement>('#perk-verify');
  perkVerifyBtn?.addEventListener('click', async () => {
    await runPerkVerify();
    announce(`Toy PERK: ${perkVerifyText}`);
    render();
  });

  const perkRevealBtn = document.querySelector<HTMLButtonElement>('#perk-reveal');
  perkRevealBtn?.addEventListener('click', () => {
    perkShowPrivate = !perkShowPrivate;
    render();
  });

  markCurrentExhibit();

  // Restore keyboard focus (and caret) to whatever control was active before
  // the DOM was rebuilt, so re-renders don't strand keyboard/AT users.
  if (previousId) {
    const restored = document.getElementById(previousId);
    if (restored instanceof HTMLElement) {
      restored.focus();
      if (caret !== null && restored instanceof HTMLInputElement) {
        try {
          restored.setSelectionRange(caret, caret);
        } catch {
          /* control does not support text selection */
        }
      }
    }
  }
}

xorThreeCardGame(42);
void runFiatShamirDemo();
void runPerkKeygen();
render();

// The Challenge stands outside #app, so drawing the exhibits again never touches a student's program.
const challenge = document.getElementById('challenge');
if (challenge) {
  mountCheatingProverChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}
