/**
 * Challenge game: recover eight secret coefficients from simulated times of `poly_tomsg`.
 *
 * Every game takes a new teaching secret from the lab's own key generator. The student's
 * program chooses the offsets that the device adds to the secret coefficients, and receives
 * nothing but cycle counts. The times come from the lab's two real timing models:
 *
 *   time_vulnerable  polyTomsgVulnerable  the division, whose cost has steps
 *   time_patched     polyTomsgPatched     Barrett reduction, one fixed cost
 *
 * Nothing here measures a real processor or a real library.
 */

import { createBudgetedGame, type KitJudgement, type StudentGame, type WireValue } from 'crypto-lab-hidden-bit/experiments';

import { generateSecretKey } from '../attack';
import { KYBER_PARAMS, polyTomsgPatched, polyTomsgVulnerable } from '../implementations';
import { coefficientSteps, getActivePlatform, setActivePlatform, type Platform } from '../timing-model';

/** The game always simulates this target, also when the page shows the other one. */
export const TARGET: Platform = 'cortex-a7';
/** How many coefficients of the message polynomial hold a secret. All others are zero. */
export const SECRET_COEFFICIENTS = 8;
export const SECRET_VALUES: readonly number[] = [-1, 0, 1];
/** Timings that one game allows, for both paths together. */
export const TIMING_BUDGET = 640;
/** `oracle.info()` is free and always returns the same values. */
export const INFO_LIMIT = 8;

export type TimedPath = 'vulnerable' | 'patched';

/** Eight coefficients of a new teaching secret, made by the lab's own generator. */
export function dealSecret(): number[] {
  return [...generateSecretKey().coeffs.slice(0, SECRET_COEFFICIENTS)];
}

/** What the device converts: offset plus secret at eight places, and zero everywhere else. */
export function deviceCoefficients(secret: readonly number[], offsets: readonly number[]): Int16Array {
  const coefficients = new Int16Array(KYBER_PARAMS.n);
  secret.forEach((value, position) => {
    coefficients[position] = (offsets[position]! + value + KYBER_PARAMS.q) % KYBER_PARAMS.q;
  });
  return coefficients;
}

/** Time `count` whole conversions with the lab's own model. The page's chosen target comes back afterwards. */
export function timeConversions(path: TimedPath, coefficients: Int16Array, count: number): number[] {
  const convert = path === 'vulnerable' ? polyTomsgVulnerable : polyTomsgPatched;
  const shown = getActivePlatform();
  setActivePlatform(TARGET);
  try {
    return Array.from({ length: count }, () => convert(coefficients).totalCycles);
  } finally {
    setActivePlatform(shown);
  }
}

/** The public facts. The program has to find out itself which offsets are useful. */
export function publicInfo(): WireValue {
  return {
    q: KYBER_PARAMS.q,
    coefficients: KYBER_PARAMS.n,
    secret_coefficients: SECRET_COEFFICIENTS,
    secret_values: [...SECRET_VALUES],
    cost_steps: coefficientSteps(TARGET).map((step) => ({ numerator: step.numerator, extra_cycles: step.jump })),
    timing_budget: TIMING_BUDGET,
  };
}

export interface RecoveryEvaluation {
  /** Positions, counted from 0, where the answer differs from the secret. */
  readonly wrong: readonly number[];
  readonly won: boolean;
}

/** All coefficients must be right. */
export function evaluateRecovery(secret: readonly number[], answer: readonly number[]): RecoveryEvaluation {
  const wrong = secret.flatMap((value, position) => (answer[position] === value ? [] : [position]));
  return { wrong, won: wrong.length === 0 };
}

const list = (values: readonly number[]): string => `[${values.join(', ')}]`;

/** Say what happened in plain words. The timings that the program took point to the reason. */
export function explainRecovery(
  secret: readonly number[],
  answer: readonly number[],
  used: Readonly<Record<TimedPath, number>>,
): { readonly title: string; readonly detail: string } {
  const { wrong, won } = evaluateRecovery(secret, answer);
  const total = used.vulnerable + used.patched;
  if (won) {
    return {
      title: `All ${SECRET_COEFFICIENTS} coefficients recovered`,
      detail: `The secret was ${list(secret)}. You used ${total} of ${TIMING_BUDGET} timings: ${used.vulnerable} on the vulnerable path and ${used.patched} on the patched path.`,
    };
  }
  let reason = 'Check first for which secret values each offset reaches a cost step. Then check whether you took enough timings: an average of many times has less noise than one time.';
  if (total === 0) reason = 'Your program took no timings, so it could only guess.';
  else if (used.vulnerable === 0) reason = 'All your timings came from the patched path. Its time never changes, so it says nothing about the secret.';
  return {
    title: `${SECRET_COEFFICIENTS - wrong.length} of ${SECRET_COEFFICIENTS} coefficients right`,
    detail: `The secret was ${list(secret)}, and your answer was ${list(answer)}. Wrong ${wrong.length === 1 ? 'position' : 'positions'}, counted from 0: ${wrong.join(', ')}. ${reason}`,
  };
}

const isWhole = (value: unknown, lowest: number, highest: number): value is number =>
  Number.isSafeInteger(value) && (value as number) >= lowest && (value as number) <= highest;

/** Check the two arguments of a timing call. A wrong one ends the game as an error. */
function readRequest(argument: unknown, path: TimedPath): { offsets: number[]; count: number } {
  if (!Array.isArray(argument) || argument.length !== 2) {
    throw new Error(`Call oracle.time_${path}(offsets, count) with two values: a list of ${SECRET_COEFFICIENTS} offsets and the number of timings.`);
  }
  const [offsets, count] = argument as [unknown, unknown];
  const highest = KYBER_PARAMS.q - 1;
  if (!Array.isArray(offsets) || offsets.length !== SECRET_COEFFICIENTS) {
    throw new Error(`The offsets must be a list of exactly ${SECRET_COEFFICIENTS} whole numbers from 0 to ${highest}.`);
  }
  const bad = offsets.findIndex((offset) => !isWhole(offset, 0, highest));
  if (bad !== -1) throw new Error(`The offset at position ${bad} is not a whole number from 0 to ${highest}.`);
  if (!isWhole(count, 1, Number.MAX_SAFE_INTEGER)) throw new Error('The number of timings must be a whole number, 1 or more.');
  return { offsets: offsets as number[], count };
}

/** Check the shape of the answer. A wrong shape is an error, never a loss. */
function readAnswer(raw: unknown): number[] {
  if (!Array.isArray(raw)) {
    throw new Error(`recover(oracle) must return a list of ${SECRET_COEFFICIENTS} numbers, each -1, 0 or 1. Text, bytes and single numbers are not accepted.`);
  }
  if (raw.length !== SECRET_COEFFICIENTS) {
    throw new Error(`recover(oracle) must return exactly ${SECRET_COEFFICIENTS} numbers, but your list has ${raw.length}.`);
  }
  const bad = raw.findIndex((item) => !SECRET_VALUES.includes(item as number));
  if (bad !== -1) throw new Error(`The item at position ${bad} of your list is not -1, 0 or 1.`);
  return raw as number[];
}

export interface TimingRecoveryOptions {
  /** Fixed secret coefficients for tests. Real games always take new ones. */
  readonly secret?: readonly number[];
}

/** One fresh game for the browser Challenge. */
export function createTimingRecoveryChallenge(options: TimingRecoveryOptions = {}): StudentGame<number[]> {
  const secret = options.secret ?? dealSecret();
  const used: Record<TimedPath, number> = { vulnerable: 0, patched: 0 };
  const timed = (path: TimedPath) => ({
    counted: true,
    // Runs first, so a wrong request or one above the budget is refused before anything is timed.
    cost: (argument: unknown): number => readRequest(argument, path).count,
    run(argument: unknown): WireValue {
      const { offsets, count } = readRequest(argument, path);
      used[path] += count;
      return timeConversions(path, deviceCoefficients(secret, offsets), count);
    },
  });

  return createBudgetedGame<number[]>({
    budget: TIMING_BUDGET,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!Array.isArray(argument) || argument.length > 0) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicInfo();
        },
      },
      time_vulnerable: timed('vulnerable'),
      time_patched: timed('patched'),
    },
    parseResult: readAnswer,
    judge(answer: number[]): KitJudgement {
      const { won, wrong } = evaluateRecovery(secret, answer);
      return {
        won,
        ...explainRecovery(secret, answer, used),
        record: {
          target: TARGET,
          secret: [...secret],
          returned: answer,
          right: SECRET_COEFFICIENTS - wrong.length,
          timings_vulnerable: used.vulnerable,
          timings_patched: used.patched,
        },
      };
    },
  });
}
