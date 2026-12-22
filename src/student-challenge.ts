import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import earlySolution from '../python/solutions/early_challenge.py?raw';
import lateSolution from '../python/solutions/late_challenge.py?raw';
import earlyStarter from '../python/starters/early_challenge.py?raw';
import lateStarter from '../python/starters/late_challenge.py?raw';
import {
  EARLY_PARTIES,
  EARLY_ROUNDS,
  INFO_LIMIT,
  MAX_ROUNDS,
  createCheatingProverGame,
  type Proof,
} from './challenge/cheating-prover';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const ANSWER =
  'Return a list of rounds (a list, not a tuple). A round is a list with one pair (share, output) for each party. A share is a list of 2 whole numbers and an output is a list of 3 whole numbers, all from 0 to 250.';

const BUDGET = `oracle.info() is free, and you may call it up to ${INFO_LIMIT} times. You return one proof per game.`;

const ORIGINAL_PAPER = {
  href: 'https://doi.org/10.1145/1250790.1250794',
  label: 'Ishai, Kushilevitz, Ostrovsky and Sahai (2007): the original MPC-in-the-Head construction',
};

const EARLY_API =
  'def forge(oracle) -> list. oracle.info() returns a dictionary: "A" is a list of 3 rows with 2 numbers each, "b" is a list of 3 numbers, "q" is 251, "parties" is 4, "rounds" is 3, and "hidden_parties" is a list with the hidden party of each round.';

export const earlyChallenge: StudentExercise<Proof> = {
  id: 'mpcith-early-challenge',
  label: 'The verifier names the hidden parties too early',
  description:
    'The verifier makes a mistake here: before you commit, it tells you which party it will not open. Build a proof that it always accepts, although the claim is false.',
  inputHint: ANSWER,
  apiHint: EARLY_API,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games in which the verifier accepted your proof of a false claim. The result is about the toy proof of this lab. It says nothing about a real signature scheme.',
  },
  card: {
    construction:
      `Each round works as in Exhibit 2. Every party has a share and an output, and the prover commits to both. The verifier opens all parties except one, the hidden party. This proof has ${EARLY_PARTIES} parties and ${EARLY_ROUNDS} rounds.`,
    game:
      'You receive the claim and the hidden party of every round. Return a proof that the verifier accepts. If you compute every output honestly, the total is never b, because no witness exists.',
    budget: BUDGET,
    predict:
      'An output that is not A·share is called a false output here. The party that has it is the corrupt party, as in Exhibit 2b. How many corrupt parties can one round have if the verifier must not find any? Which party must it be?',
    notes: [
      'Parties are counted from 0 here, as in a Python list. Party 0 in your list is Party 1 on the cards of Exhibit 2.',
      'Why is the claim false? For a true claim in this toy model, linear equations give you a witness, and then you need no cheating.',
    ],
    links: [ORIGINAL_PAPER],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: earlyStarter, apiHint: EARLY_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: earlySolution,
    title: 'Put the false output into the hidden party',
    prediction:
      'Every fresh game is won: 100% success. A program that always corrupts party 0 is right in all three rounds in 1 of 64 games, about 1.6%.',
    explanation:
      'The honest outputs do not add up to b. The program computes the missing amount, which is b minus the total, and adds all of it to one output. Now the total is b, and exactly one output is false. The program puts it into the party that the verifier will not open, so every opened party is correct.\n\nTwo false outputs in one round never work, because the verifier opens all parties except one. The mistake of this verifier is the order: it must choose after the prover has committed. In the second exercise it does, and then you can only guess.',
  },
  createGame: () => createCheatingProverGame('early-challenge'),
};

const LATE_API =
  'def forge(oracle) -> list. oracle.info() returns a dictionary: "A" is a list of 3 rows with 2 numbers each, "b" is a list of 3 numbers, and "q" is 251. The length of your list is the number of rounds. The length of each round is the number of parties.';

export const lateChallenge: StudentExercise<Proof> = {
  id: 'mpcith-late-challenge',
  label: 'The verifier chooses after you commit',
  description:
    'This is the right order: first you commit, then the verifier chooses. You decide how many parties and rounds the proof has. Predict how often the verifier accepts a false claim, and then measure it.',
  inputHint: ANSWER,
  apiHint: LATE_API,
  metric: {
    kind: 'forgery',
    explanation:
      'Success is the share of fresh games in which the verifier accepted your proof of a false claim. For the best cheating prover, this rate is an estimate of the soundness error of the proof size that you chose. The result is about the toy proof of this lab. It says nothing about a real signature scheme.',
  },
  card: {
    construction:
      `The proof works as in the first exercise, but now the verifier chooses with new randomness after the game has committed to your answer. In every round, each party is hidden with the same chance. A proof has 2, 4 or 8 parties and 1 to ${MAX_ROUNDS} rounds, and every round has the same number of parties.`,
    game:
      'Choose a size and return a proof that the verifier accepts. One game is one attempt, so your success rate shows how often your false claim is accepted. The best rate that any cheating prover can reach is called the soundness error.',
    budget: BUDGET,
    predict:
      'Take 4 parties and 1 round first. One party is corrupt: it has the false output. How likely is it that the verifier hides exactly this party? Type your answer into “My predicted success rate” before you run.',
    notes: [
      'Run at least 100 games for each size. Beside your success rate, the page shows a 95% Wilson interval. In about 95 of 100 such experiments, this interval contains the true rate. After 25 wins in 100 games it goes from about 17.5% to 34.3%.',
      'In a real protocol the prover cannot choose the size. Here you may change it, to see how the size changes the rate.',
    ],
    links: [
      ORIGINAL_PAPER,
      {
        href: 'https://eprint.iacr.org/2022/1645',
        label: 'Aguilar-Melchor and others (2022), abstract: D runs with N parties are as sound as one run with N^D parties',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: lateStarter, apiHint: LATE_API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: lateSolution,
    title: 'Corrupt one party and hope that it stays hidden',
    prediction:
      'With 4 parties and 1 round, about 25 of 100 fresh games are won. For N parties and τ rounds the predicted rate is (1/N)^τ. Your own result changes a little from run to run.',
    explanation:
      'The total must be b, so at least one output in every round is false. The verifier opens all parties except one, so it always finds a second false output. The best plan is one false output in every round. The verifier hides each party with chance 1/N, and it chooses after the commitment. So it does not matter which party you corrupt.\n\nMore parties and more rounds both help the verifier. One round with 8 parties and three rounds with 2 parties have the same predicted rate, 12.5%. Two rounds with 4 parties have 6.25%. This is the formula (1/N)^τ from Exhibit 2b. No program can do better in this game, because no x satisfies the claim.',
  },
  createGame: () => createCheatingProverGame('late-challenge'),
};

const QUICK_REFERENCE =
  'In this lab, <code>forge(oracle)</code> returns a list of rounds. A proof with one round is <code>return [round_1]</code>, and <code>round_1</code> is a list of pairs: <code>[(share, output), (share, output)]</code>.';

export function mountCheatingProverChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [earlyChallenge, lateChallenge],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Make the verifier accept a false claim, and predict how often this works.',
    intro:
      'In Exhibit 2b the page cheats for you. Now you write the cheating prover yourself in Python and measure how often the verifier accepts. The claim is false in every game, so nobody has a witness and no honest proof exists. In the first exercise the verifier names the hidden parties too early, and in the second one it chooses them at the right time.',
    rules:
      'The claim says that some x satisfies A·x = b (mod 251). Every game makes a new public matrix A and a new target b, and the claim is always false: no such x exists. Your program returns the share and the output of every party in every round. The game commits to these values with this lab’s own code, and nothing can change after that. The verifier checks two things in every round. First, the outputs of all parties must add up to b. Second, every opened party must have output = A·share. You win a game when all rounds pass both checks. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new claim. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds for one game is stopped, and the next run starts clean.',
    traceHint:
      'This shows the claim that your program received and what the verifier decided.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write the first attack. Then change it: add one part of the missing amount (b minus the total) to one party, and the rest to another party. Explain why the verifier always finds a false output.',
        'In the second exercise, predict the rate for 4 parties and 1 round. Run 100 games and check whether your prediction lies inside the Wilson interval.',
        'Corrupt a different party and measure again. Explain why the predicted rate stays the same.',
        'Find two different sizes with the same predicted rate, and measure both.',
        'With 8 parties, how many rounds bring the predicted rate below one in a million? Calculate this. The page allows at most 4 rounds.',
      ],
      handIn: 'Hand in your two programs, the exported results with your predictions, and your answers to steps 1, 3 and 5.',
    },
    defaultTrials: 100,
    maxTrials: 400,
    pythonKit: { href: 'mpcith-sign-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'mpcith-sign-challenge.json',
    onMount: (mounted) => {
      // The shared quick reference says that forge() returns a message and a tag. In this lab it returns a list.
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('return annotation')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
    },
  });
}
