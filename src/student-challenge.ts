import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import timingSolution from '../python/solutions/timing_recovery.py?raw';
import timingStarter from '../python/starters/timing_recovery.py?raw';
import {
  createTimingRecoveryChallenge,
  INFO_LIMIT,
  SECRET_COEFFICIENTS,
  TIMING_BUDGET,
} from './challenge/timing-recovery';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return []; }';

const API = `def recover(oracle) -> list[int]. oracle.time_vulnerable(offsets, count) times the vulnerable path, and oracle.time_patched(offsets, count) times the patched path. offsets is a list of ${SECRET_COEFFICIENTS} whole numbers from 0 to 3328, one for each secret coefficient. count is the number of timings. Both methods return a list with one number for each timing: the simulated cycles of one whole conversion. oracle.info() returns a dictionary with the public facts of this target, among them the cost steps of the division.`;

/** The shared quick reference describes programs that return bytes. This exercise returns a list of numbers. */
const QUICK_REFERENCE = `In this exercise <code>recover(oracle)</code> returns a list of ${SECRET_COEFFICIENTS} numbers, each <code>-1</code>, <code>0</code> or <code>1</code>. Coefficient 0 comes first.`;

export const timingRecovery: StudentExercise<number[]> = {
  id: 'kyberslash-timing-recovery',
  label: `Recover ${SECRET_COEFFICIENTS} secret coefficients from timing`,
  description: `The device keeps ${SECRET_COEFFICIENTS} secret coefficients, each −1, 0 or +1. It adds one of your offsets to each of them and then converts the polynomial to message bits. You see only how long the whole conversion takes.`,
  inputHint: `Return a list of ${SECRET_COEFFICIENTS} numbers, each -1, 0 or 1. The first number is coefficient 0.`,
  apiHint: API,
  metric: {
    kind: 'recovery',
    explanation: `Success is the share of fresh games that you won. A game counts as won only when all ${SECRET_COEFFICIENTS} coefficients are right. All times come from the timing model of this lab. The result says nothing about a real processor or a real library.`,
  },
  card: {
    construction: `This is always the simulated Cortex-A7 of this lab, also when you chose the Cortex-M4 above. The device adds your ${SECRET_COEFFICIENTS} offsets to the ${SECRET_COEFFICIENTS} secret coefficients, modulo q = 3329. The other 248 coefficients are zero. Then it runs poly_tomsg on all 256. For each of these 256 coefficients, called w, the vulnerable path divides the numerator 2w + 1664 by q. This division takes more cycles from certain numerators on, and oracle.info() lists these cost steps. The patched path uses Barrett reduction, which has one fixed cost.`,
    game: `Choose offsets, read the times, and return the ${SECRET_COEFFICIENTS} secret coefficients. The secret stays the same during one game. Every game has a new secret.`,
    budget: `You may take ${TIMING_BUDGET} timings per game on both paths together. One call can take many timings of the same offsets. Reading oracle.info() is free, and you may do it up to ${INFO_LIMIT} times. You get one answer per game.`,
    predict:
      'Before you run anything, decide how many of 10 games your program will win on the vulnerable path, and how many the same program will win on the patched path.',
    notes: [
      'One time covers all 256 divisions. Each division adds some noise: a small change that looks random. Take a few timings of the same offsets first and see how much they differ.',
    ],
    links: [
      {
        href: 'https://doi.org/10.46586/tches.v2025.i2.209-234',
        label: 'Bernstein and others, KyberSlash (2025): the paper behind this lab',
      },
    ],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: timingStarter, apiHint: API },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: timingSolution,
    title: 'Two offsets next to the cost step, and an average for each',
    prediction:
      'Nearly every fresh game should be won. A careful calculation gives at most 3 lost games in 1,000. On the patched path the same program wins about 1 game in 11,000.',
    explanation:
      'The largest cost step is at numerator 3,329. The smallest coefficient that reaches it is 833, because 2 · 833 + 1664 = 3,330. With offset 832 the division is slow only for the secret +1. With offset 833 it is slow for 0 and for +1. So the program counts the slow offsets: none means −1, one means 0, and two mean +1. The other seven coefficients wait at offset 100, where no secret value reaches a step, so only one coefficient changes the time. One time contains the noise of 256 divisions. That noise can hide a step of 20 cycles, so the program compares averages of 32 timings. On the patched path every conversion takes 4,128 cycles, whatever the secret is. The program then sees no slow division and returns −1 eight times, which is only a guess.',
  },
  createGame: () => createTimingRecoveryChallenge(),
};

export function mountKyberSlashChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [timingRecovery],
    kind: 'Recover',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: `Recover ${SECRET_COEFFICIENTS} secret coefficients from simulated times, and test whether the same attack still works after the Barrett-reduction fix.`,
    intro:
      'Exhibit 3 reads one coefficient at a time and shows you the cost of one division. Here you write the attack yourself in Python, and you see only the time of a whole conversion with 256 divisions. You decide which offsets to send and how many timings to take. Then you run the same program on the patched path and measure how often it still wins.',
    rules: `Every game makes a new secret. You win a game when all ${SECRET_COEFFICIENTS} coefficients that you return are right. One wrong coefficient loses the game. A program that only guesses wins less than 1 game in 2,000. An exception, a wrong request, more than ${TIMING_BUDGET} timings, a wrong return type or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new secret. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the offsets that your program sent, the times that it received, and which coefficients were wrong. In a timing request, the last number of the input is the number of timings. A long list of times is shortened.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'For the offsets 832 and 833, write down for which secret values (−1, 0 or +1) the numerator reaches the cost step at 3,329.',
        'Take 32 timings of the same offsets. Write down the smallest time, the largest time and the average, and compare them with a step of 20 cycles.',
        'Write the attack and measure its success. Then take only one timing for each request, and explain why most games are lost.',
        'In your winning program, replace time_vulnerable with time_patched. Predict the result before you run it.',
        'Explain why more timings help on the vulnerable path but not on the patched path.',
      ],
      handIn: 'Hand in your program, the exported results for both paths and your answers to the first and the last step.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'kyberslash-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'kyberslash-challenge.json',
    onMount: (mounted) => {
      addNativeKitNotice(mounted);
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        const text = item.textContent ?? '';
        if (text.includes('serialized bytes')) item.innerHTML = QUICK_REFERENCE;
        else if (text.includes('byte format on the card')) item.remove();
      }
      // The section and the box inside it carry the same name. A screen reader needs two different names.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text');
    },
  });
}
