# crypto-lab-mpcith-sign

## What It Is

This demo implements MPC-in-the-Head signatures using additive secret sharing,
SHA-256 commitments, Merkle proofs, and the Fiat-Shamir transform for
non-interactive signing. It demonstrates a toy linear relation proof for
knowledge of a witness x where A*x = b (mod q), plus a toy PERK-style
permutation witness flow. The secret you type is threaded through the whole
round: each byte becomes a coordinate of the witness x, a fresh public matrix A
is drawn, and b = A*x is published — so the party cards share *your* witness,
never a discarded one. The exhibit is honest about its simplification: an
expandable note names this as the **linear special case** (parties only apply
A*share and the outputs sum to b purely by linearity — no interaction, no
correlated randomness) and explains that real MPCitH earns its name on
*nonlinear* relations, where seed trees and correlated randomness enter. A
partial-view illustration shows that the sealed party's output is pinned by
b − Σ(revealed outputs). The slider edits a candidate hidden share while keeping
opened-share bytes fixed; arbitrary coordinate changes generally fail the same
public statement. Only kernel-direction edits preserve A*x=b, and even those do
not preserve the original committed share bytes automatically. Commitments and
the Merkle root are not regenerated, so this is not the same accepted transcript
or a zero-knowledge simulation proof. The public toy linear statement can itself
determine a witness. A **Sign this round** button carries the
exact secret, N, A and b into the Fiat-Shamir exhibit, so the same statement
is signed with fresh committed rounds alongside the interactive round. A cheating-prover
sandbox drives the soundness bound (1 - 1/N) and (1/N)^tau live, and PERK is
framed as the *same wrapper around a different hard problem* (permuted kernel),
shown as an actual rearrangement of y into x. The algorithm family is
post-quantum and zero-knowledge oriented, with signature security tied to hash
commitments and the hardness of the underlying statement relation. It is an
educational model, not a production cryptographic implementation.

In the **Challenge**, students write the cheating prover themselves in Python and measure how
often the verifier accepts a false claim.

## Exhibits

1. **The Idea** — the three-card XOR analogy (XOR = + mod 2 in GF(2)), bridged
   explicitly to the same operation over a larger group (+ mod q) in Exhibit 2.
2. **MPC Party Simulation** — split your witness across N parties, commit each
   view, challenge, and open all-but-one; with first-encounter glosses for
   *additive secret sharing*, *commitment*, *binding*, and *all-but-one opening*,
   an honest "what does MPC really mean here?" note (the linear special case),
   and a partial-view slider (required output pinned, opened shares fixed; no alternate accepted transcript or simulation proof).
3. **Fiat-Shamir Signature** — replace the live verifier with a hash; the
   **Sign this round** button threads Exhibit 2's exact statement here so you
   watch that statement be signed with fresh committed rounds, and Modify Message shows message →
   challenge → hidden-party movement over the same statement.
4. **Toy PERK** — same MPCitH wrapper, a *different* hard statement (permuted
   kernel) inside, visualized as a permutation rearranging y into x.
5. **Security Diversity** — assumption diversity table (lattice vs hash vs
   MPCitH), reinforcing that MPCitH is a compiler, not a single scheme.
6. **Challenge** — write a cheating prover in Python, predict its success rate, and measure it.

## Challenge: Write the Cheating Prover in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-mpcith-sign/#challenge) lets
students write and run Python in the page. It has two exercises at advanced level.

| Exercise | What the program receives | Predicted result |
| --- | --- | --- |
| The verifier names the hidden parties too early | the claim (A, b, q) and the hidden party of each of 3 rounds, with 4 parties | a good program wins every game; a program that always corrupts the same party wins about 1 of 64 |
| The verifier chooses after you commit | only the claim; the program chooses 2, 4 or 8 parties (N) and 1 to 4 rounds (τ) | at most (1/N)^τ, for example 25% with 4 parties and 1 round |

Every game makes a new claim A·x = b (mod 251) that **no** x satisfies. A true claim would not work
here: in this toy linear model, anyone can compute a witness from A and b, and then no cheating is
needed. The program returns a list of rounds, with one pair `(share, output)` for each party. The
game commits to these values and lets the verifier hide one party per round. A game is won only
when both of these are true in every round:

1. The outputs of all parties add up to b.
2. Every opened party has output = A·share. The lab's own `verify()` in `src/mpcith.ts` decides this.

The game checks the first condition itself, because `verify()` sees only the opened parties.
In the second exercise one game is one attempt against new verifier randomness, so the success rate
measures the soundness error of the chosen size. The page plays 10 to 400 fresh games and shows
the student's prediction beside the measured rate and its 95% Wilson interval.

The first worked solution wins every game, and the second one wins at the predicted rate. The
starters win no game, because honest outputs never add up to b. A program that puts two false
outputs into one round wins none either, because one of them is always opened. An exception, a
wrong return type or a timeout stops the run as an error and is never counted as a win. The result
is about the toy proof in this lab, not about a real signature scheme.

The rules of the game are in `src/challenge/cheating-prover.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `mpcith-sign-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## When to Use It

- Teaching how interactive identification becomes signatures with Fiat-Shamir.
  This demo exposes commit, challenge, and response artifacts directly.
- Explaining additive secret sharing and all-but-one view opening in MPCitH.
  The party cards show shares, local outputs, commitments, and hidden-view flow.
- Comparing assumption diversity against lattice-based signatures.
  The exhibits contrast MPCitH tradeoffs such as larger signatures.
- Prototyping UI-level understanding of toy PERK-style permutation witnesses.
  It shows relation checks and verification outcomes in browser-only TypeScript.
- Do NOT use it for production key management or compliance claims.
  Toy parameters and educational code are not suitable for deployment security.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-mpcith-sign](https://systemslibrarian.github.io/crypto-lab-mpcith-sign/)**

The live app lets you split a secret into shares, run simulated party views,
issue a challenge, and verify revealed views in an MPCitH-style round — with the
typed secret threaded through as the witness. After verifying, a partial-view
panel distinguishes unchanged opened-share bytes from a full accepted transcript;
it does not prove witness privacy, and a separate cheating-prover
experiment tallies caught-vs-slipped attempts converging on (1 - 1/N) with a tau
slider that shrinks (1/N)^tau. You can also run Fiat-Shamir signing traces
(with a message -> challenge -> hidden-party diff on "Modify Message") and a toy
PERK sign/verify flow that visualizes pi as a rearrangement of y into x, all
while adjusting controls such as party count N and field prime q.

## What Can Go Wrong

- Large signatures: MPCitH signatures carry per-execution commitment and seed-tree data, so they are far larger than lattice signatures — underestimating this breaks bandwidth budgets.
- Too few repetitions: soundness depends on the number of parallel executions and the challenge space; using too few leaves a forger a non-negligible cheating probability.
- Weak Fiat-Shamir: if the challenge hash does not bind all commitments and public inputs, an attacker can grind the transcript and forge signatures — the classic weak-Fiat-Shamir failure.
- Predictable or reused seeds: the all-but-one opening relies on the unopened view's randomness staying hidden; bad RNG or seed reuse can leak the witness.
- Toy parameters and no constant-time guarantees: this educational code uses small fields and is not side-channel hardened.

### VOLE-in-the-Head power-leakage research — October 18, 2026

[Li et al., *DPA-style Attacks on VOLE-in-the-Head Signature Schemes*, ePrint 2026/2519](https://eprint.iacr.org/2026/2519), received October 17 and revised October 18, is a **preprint with demonstrated, attack-model-conditional results**. The authors report attacks on FAEST and SDitH that recover the secret witness from leakage of sensitive VOLE intermediate values, enabling forgery. Validation uses simulated leakage and power measurements on three ARM Cortex-M4 devices.

This requires power-leakage observations, not just a public key; it does not establish a mathematical break of these schemes. The lab's toy PERK-style construction implements neither FAEST nor SDitH and does not reproduce these attacks. Exhibit 5 links the paper to distinguish mathematical-assumption diversity from implementation resistance to side channels; the result is not generalized to all MPC-in-the-Head signatures.

## Real-World Usage

- NIST additional-signatures on-ramp: several MPC-in-the-Head submissions entered NIST's call for additional post-quantum signatures. On May 14, 2026 NIST advanced nine candidates to Round 3, among them SDitH, MQOM and FAEST — [NIST IR 8610](https://doi.org/10.6028/NIST.IR.8610) Table 3 groups all three under MPC-in-the-Head, FAEST by way of the VOLE-in-the-Head framework; the Round 2 MPCitH candidates PERK, RYDE, and Mirath (listed by NIST as the merger of MIRA/MiRitH) did not advance. None is standardized. Round 3 advancement is not a specification change. The lab's comparison table names one parameter set per scheme and quotes its size from that scheme's own current specification: [PERK v2.2.0](https://pqc-perk.org/assets/downloads/perk-v2.2.0.pdf) (December 20, 2025) Table 5 gives PERK-1-Short 3.48 kB; [Mirath v2.1.0](https://pqc-mirath.org/assets/downloads/mirath_v2.1.0.pdf) (September 23, 2025) Table 8 gives Mirath-1a-short 3,182 B; [FAEST v3.0](https://faest.info/faest-spec-v3.0.pdf) (September 1, 2026) Table 9.3 gives FAEST-128s 4,066 B. The rounds differ and the page says which is which: FAEST v3.0 is the Round 3 submission, while PERK and Mirath are Round 2 submissions that did not advance. No standard names any of these schemes, so these are submission-package names, not standardized parameter-set names. Status reviewed November 15, 2026 against [NIST IR 8610](https://doi.org/10.6028/NIST.IR.8610), the [NIST announcement](https://csrc.nist.gov/News/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc) and the [Round 3 candidate list](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures) (which files FAEST under "Symmetric-based Signatures" instead — the two groupings are kept apart here, not merged).
- Picnic: an earlier MPCitH/ZKBoo-based signature that reached the alternate-candidate stage of the original NIST PQC process, demonstrating signatures from symmetric primitives alone.
- Assumption diversity: MPCitH lets signatures be built from hash/block-cipher hardness, hedging against breaks in structured lattice or code assumptions.
- Cryptanalysis and research: the family is an active area for analyzing the size/soundness tradeoffs of zero-knowledge-derived signatures.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-mpcith-sign
cd crypto-lab-mpcith-sign
npm install
npm run dev
```

## Testing

Run the cryptographic test suite and the browser gate (both gated in CI before
every deploy):

```bash
npm test                          # unit tests and the Python kit tests
npm run test:a11y                 # browser gate (Playwright): on-screen claims + WCAG A/AA
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **43 unit tests**, 12 of them for the Challenge.
- **13 tests for the Python kit**, which has its own separate Python version of the game.
- **27 browser tests**, 15 of them for the Challenge. They run real Python in the page.
- **57 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/cheating-prover.json` holds proofs that the page and the kit must both judge in the
same way. Its values were computed with standard command-line tools, not with this lab's code.

See [VERIFICATION.md](VERIFICATION.md) for the invariants each test enforces.

`e2e/claims.spec.ts` gates the page itself: it re-derives each on-screen headline
from the numbers the page printed — the three cards against the secret they XOR
to, the party shares against the witness, the party outputs against the published
`b`, the zero-knowledge required output against `b − Σ(revealed outputs)`, the
cheating tally against `(1/N)^τ`, the threaded signature against the exact `b`
Exhibit 2 published, and PERK's `x` against the `y` slots `π` names.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **MPC-in-the-head construction.** Yuval Ishai, Eyal Kushilevitz, Rafail Ostrovsky, Amit Sahai. Zero-knowledge from secure multiparty computation. Proceedings of the 39th Annual ACM Symposium on Theory of Computing, 2007, pp. 21-30. [doi:10.1145/1250790.1250794](https://doi.org/10.1145/1250790.1250794). The original STOC 2007 construction paper; its separate journal edition has a different title and DOI.
- **SHA-256 commitment component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The hash-function standard for the SHA-256 commitments.
- **Original Fiat–Shamir approach.** Amos Fiat, Adi Shamir. How To Prove Yourself: Practical Solutions to Identification and Signature Problems. Advances in Cryptology — CRYPTO ’86, LNCS 263, pp. 186–194, 1987. [doi:10.1007/3-540-47721-7_12](https://doi.org/10.1007/3-540-47721-7_12). The original Fiat–Shamir work supplies the historical approach for replacing an interactive challenge with a hash-derived challenge. The lab’s MPC-in-the-head transcript has its own statement, commitments and encodings; this reference is not a proof of that custom composition.
- **Signatures from symmetric-key zero-knowledge proofs.** Melissa Chase, David Derler, Steven Goldfeder, Claudio Orlandi, Sebastian Ramacher, Christian Rechberger, Daniel Slamanig, Greg Zaverucha. Post-Quantum Zero-Knowledge and Signatures from Symmetric-Key Primitives. Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security (CCS 2017), pp. 1825–1842, 2017. [doi:10.1145/3133956.3133997](https://doi.org/10.1145/3133956.3133997). Builds signatures whose public key is y = f(x) for a symmetric-key one-way function f and whose signature is a non-interactive zero-knowledge proof of x bound to the message, made with the Fiat–Shamir or Unruh transform; Exhibit 3 has the same shape, with a toy linear statement in place of a cipher circuit.
- **Merkle hash-tree foundation.** Ralph C. Merkle. A Digital Signature Based on a Conventional Encryption Function. Advances in Cryptology — CRYPTO ’87, LNCS 293, pp. 369–378, 1988. [doi:10.1007/3-540-48184-2_32](https://doi.org/10.1007/3-540-48184-2_32). Merkle’s hash-tree construction supplies the foundation for authenticating a set of committed values with a compact path. This is the tree layer used by the lab’s commitments, not the same signature construction as MPC-in-the-head signing.
- **Weak Fiat–Shamir attacks.** Quang Dao, Jim Miller, Opal Wright, Paul Grubbs. Weak Fiat-Shamir Attacks on Modern Proof Systems. 2023 IEEE Symposium on Security and Privacy (SP), pp. 199–216, 2023. [doi:10.1109/sp46215.2023.10179408](https://doi.org/10.1109/sp46215.2023.10179408). Finds 30 open-source implementations of 12 proof systems that use the so-called weak Fiat–Shamir transformation and builds knowledge-soundness attacks on four of them, including Bulletproofs and Plonk; this is the weak Fiat–Shamir failure in the README’s What Can Go Wrong list, a challenge hash that leaves out some of the commitments or public inputs, and the Challenge’s first exercise shows the interactive version of the same mistake: a verifier that names the hidden parties before the prover commits.
- **Side-channel attack and masking for MPC-in-the-head signatures.** Diego F. Aranha, Sebastian Berndt, Thomas Eisenbarth, Okan Seker, Akira Takahashi, Luca Wilke, Greg Zaverucha. Side-Channel Protections for Picnic Signatures. IACR Transactions on Cryptographic Hardware and Embedded Systems, 2021(4), pp. 239–282, 2021. [doi:10.46586/tches.v2021.i4.239-282](https://doi.org/10.46586/tches.v2021.i4.239-282). Presents a new attack showing that known side-channel countermeasures are not sufficient when the MPC protocol uses preprocessing, as in Picnic3, then masks the Katz–Kolesnikov–Wang proof system and measures the cost on an ARM Cortex-M4; read it with Exhibit 5’s power-leakage note and the README’s warning under What Can Go Wrong that this lab’s code is not side-channel hardened.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`, and Related demos below comes from `src/related.json`. Run `npm run reading:write` in the application directory after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ZK Proof Lab](https://systemslibrarian.github.io/crypto-lab-zk-proof-lab/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [Multivariate UOV](https://systemslibrarian.github.io/crypto-lab-multivariate/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
