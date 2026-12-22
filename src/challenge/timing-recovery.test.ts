import type { StudentGame, StudentOutcome } from 'crypto-lab-hidden-bit/experiments';
import { afterEach, describe, expect, it, vi } from 'vitest';

import fixture from '../../python/fixtures/timing-recovery.json';
import { BARRETT_INV_Q } from '../implementations';
import { getActivePlatform, setActivePlatform, simulatedDivCycles } from '../timing-model';
import {
  createTimingRecoveryChallenge,
  dealSecret,
  deviceCoefficients,
  evaluateRecovery,
  explainRecovery,
  INFO_LIMIT,
  SECRET_COEFFICIENTS,
  SECRET_VALUES,
  TARGET,
  TIMING_BUDGET,
  timeConversions,
  type TimedPath,
} from './timing-recovery';

type Game = StudentGame<number[]>;
const SECRET = fixture.secret;
const QUIET = Array<number>(8).fill(100);
const requests = fixture.requests_in_order_from_the_start_of_the_noise_sequence;

const ask = async (game: Game, path: TimedPath, offsets: unknown, count: unknown): Promise<number[]> =>
  await game.oracles[`time_${path}`]!([offsets, count] as never) as number[];
const answer = async (game: Game, value: unknown): Promise<StudentOutcome> => game.finish(game.parseResult(value));
const mean = (values: readonly number[]): number => values.reduce((sum, value) => sum + value, 0) / values.length;

/** The worked solution: two probes at the cost step for one coefficient at a time. */
async function attack(game: Game, path: TimedPath): Promise<number[]> {
  const limit = mean(await ask(game, path, QUIET, 128)) + 10;
  const found: number[] = [];
  for (let position = 0; position < 8; position += 1) {
    let slow = 0;
    for (const offset of [832, 833]) {
      if (mean(await ask(game, path, QUIET.with(position, offset), 32)) > limit) slow += 1;
    }
    found.push(slow - 1);
  }
  return found;
}

afterEach(() => { setActivePlatform('cortex-a7'); });

describe('KyberSlash timing recovery Challenge', () => {
  it('pins the limits and discloses the public facts and nothing else', async () => {
    expect([SECRET_COEFFICIENTS, TIMING_BUDGET, INFO_LIMIT, TARGET]).toEqual([8, 640, 8, 'cortex-a7']);
    expect(SECRET_VALUES).toEqual([-1, 0, 1]);
    expect(await createTimingRecoveryChallenge({ secret: SECRET }).oracles.info!([])).toEqual({
      q: 3329,
      coefficients: 256,
      secret_coefficients: 8,
      secret_values: [-1, 0, 1],
      cost_steps: [
        { numerator: 3329, extra_cycles: 20 },
        { numerator: 4096, extra_cycles: 2 },
        { numerator: 8192, extra_cycles: 1 },
      ],
      timing_budget: 640,
    });
  });

  it('reproduces the separately computed times on both paths', async () => {
    // A fresh copy of the modules starts the lab's noise sequence from its first value again.
    vi.resetModules();
    const fresh = await import('./timing-recovery');
    const game = fresh.createTimingRecoveryChallenge({ secret: SECRET });
    for (const { offsets, times } of requests) {
      expect(await ask(game, 'vulnerable', offsets, times.length)).toEqual(times);
    }
    for (const { offsets, patched } of requests) {
      expect(await ask(game, 'patched', offsets, 3)).toEqual([patched, patched, patched]);
    }
    for (const [coefficient, cycles] of fixture.cost_by_coefficient) {
      expect(simulatedDivCycles(2 * coefficient! + 1664, 3329, false), `coefficient ${coefficient}`).toBe(cycles);
    }
  });

  it('adds each offset to its own secret coefficient modulo q and leaves the rest at zero', () => {
    const converted = [...deviceCoefficients([1, 0, -1, 1, 0, -1, 0, 1], [833, 832, 833, 3328, 0, 0, 3264, 1215])];
    expect(converted).toHaveLength(256);
    expect(converted.slice(0, 8)).toEqual([834, 832, 832, 0, 0, 3328, 3264, 1216]);
    expect(converted.slice(8).every((value) => value === 0)).toBe(true);
  });

  it('simulates the Cortex-A7 whatever the page shows, and leaves the page as it was', async () => {
    setActivePlatform('cortex-m4');
    const game = createTimingRecoveryChallenge({ secret: SECRET });
    // The Cortex-M4 model would give about 1,824 cycles on both paths.
    expect(Math.min(...await ask(game, 'vulnerable', QUIET, 8))).toBeGreaterThan(11_000);
    expect(await ask(game, 'patched', QUIET, 1)).toEqual([4128]);
    expect(getActivePlatform()).toBe('cortex-m4');
    expect(() => timeConversions('vulnerable', null as never, 1)).toThrow();
    expect(getActivePlatform()).toBe('cortex-m4');
  });

  it('is won by the two probes in fresh games, and the patched path gives the program nothing', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createTimingRecoveryChallenge();
      expect(await answer(game, await attack(game, 'vulnerable')))
        .toMatchObject({ won: true, title: 'All 8 coefficients recovered' });
    }
    const control = createTimingRecoveryChallenge({ secret: SECRET });
    const guess = await attack(control, 'patched');
    expect(guess).toEqual(Array(8).fill(-1));
    const lost = await answer(control, guess);
    expect(lost).toMatchObject({ won: false, title: '2 of 8 coefficients right' });
    expect(lost.detail).toContain('Its time never changes');
  });

  it('takes a new secret from the lab for every game', async () => {
    const secrets = Array.from({ length: 2000 }, () => dealSecret());
    expect(secrets.every((secret) => secret.length === 8 && secret.every((value) => SECRET_VALUES.includes(value)))).toBe(true);
    // 16,000 draws with P(0) = 6/16 and P(+1) = P(-1) = 5/16: 0.025 is more than six standard deviations.
    for (const [value, share] of [[-1, 5 / 16], [0, 6 / 16], [1, 5 / 16]] as const) {
      expect(Math.abs(secrets.flat().filter((item) => item === value).length / 16_000 - share)).toBeLessThan(0.025);
    }
    expect(new Set(secrets.map(String)).size).toBeGreaterThan(1000);
    // The game itself uses these new secrets. One fixed answer is right in about 4 of 10,000 games.
    let wins = 0;
    for (let trial = 0; trial < 100; trial += 1) {
      wins += Number((await answer(createTimingRecoveryChallenge(), SECRET)).won);
    }
    expect(wins).toBeLessThan(5);
  });

  it('needs all eight coefficients, and one wrong number loses', async () => {
    expect(evaluateRecovery(SECRET, SECRET)).toEqual({ wrong: [], won: true });
    expect((await answer(createTimingRecoveryChallenge({ secret: SECRET }), SECRET)).won).toBe(true);
    for (let position = 0; position < 8; position += 1) {
      const other = SECRET.with(position, SECRET[position] === 0 ? 1 : 0);
      expect(evaluateRecovery(SECRET, other)).toEqual({ wrong: [position], won: false });
      expect(await answer(createTimingRecoveryChallenge({ secret: SECRET }), other))
        .toMatchObject({ won: false, title: '7 of 8 coefficients right' });
    }
    expect(evaluateRecovery(SECRET, SECRET.map((value) => -value)).wrong).toEqual([0, 2, 3, 5, 7]);
  });

  it('explains a win and every kind of loss in plain words', () => {
    const say = (given: readonly number[], vulnerable: number, patched: number): string => {
      const { title, detail } = explainRecovery(SECRET, given, { vulnerable, patched });
      return `${title}: ${detail}`;
    };
    const shown = '[1, 0, -1, 1, 0, -1, 0, 1]';
    expect(say(SECRET, 600, 32)).toBe(`All 8 coefficients recovered: The secret was ${shown}. You used 632 of 640 timings: 600 on the vulnerable path and 32 on the patched path.`);
    const nearly = say(SECRET.with(3, 0), 600, 32);
    expect(nearly).toContain(`7 of 8 coefficients right: The secret was ${shown}, and your answer was [1, 0, -1, 0, 0, -1, 0, 1]. Wrong position, counted from 0: 3. Check first for which secret values each offset reaches a cost step.`);
    expect(nearly).toContain('an average of many times has less noise');
    const zeros = Array<number>(8).fill(0);
    expect(say(zeros, 0, 0)).toContain('3 of 8 coefficients right');
    expect(say(zeros, 0, 0)).toContain('Wrong positions, counted from 0: 0, 2, 3, 5, 7. Your program took no timings, so it could only guess.');
    expect(say(zeros, 0, 640)).toContain('All your timings came from the patched path. Its time never changes');
    expect(say(zeros, 1, 639)).toContain('Check first for which secret values');
  });

  it('stops the game on an answer that is not eight numbers of -1, 0 or 1', () => {
    const { parseResult } = createTimingRecoveryChallenge({ secret: SECRET });
    expect(parseResult([1, -0, -1, 1, 0, -1, 0, 1])).toHaveLength(8);
    for (const wrong of [null, 7, '10-110-101', new Uint8Array(8), { 0: 1 }]) {
      expect(() => parseResult(wrong)).toThrow(/must return a list of 8 numbers, each -1, 0 or 1/);
    }
    for (const length of [0, 7, 9]) {
      expect(() => parseResult(Array(length).fill(0))).toThrow(`must return exactly 8 numbers, but your list has ${length}.`);
    }
    for (const wrong of [2, -2, 0.5, true, false, null, '1', [1]]) {
      expect(() => parseResult([1, 0, -1, wrong, 0, -1, 0, 1])).toThrow('The item at position 3 of your list is not -1, 0 or 1.');
    }
  });

  it('stops the game on a wrong request', async () => {
    const refuse = async (argument: unknown, says: RegExp): Promise<void> => {
      for (const path of ['vulnerable', 'patched'] as const) {
        const game = createTimingRecoveryChallenge({ secret: SECRET });
        await expect(game.oracles[`time_${path}`]!(argument as never)).rejects.toThrow(says);
        await expect(game.oracles.info!([])).rejects.toThrow(/ended/);
      }
    };
    for (const wrong of [[], QUIET, 5, [QUIET], [QUIET, 1, 1]]) {
      await refuse(wrong, /Call oracle\.time_(vulnerable|patched)\(offsets, count\) with two values/);
    }
    for (const wrong of [100, new Uint8Array(8), QUIET.slice(1), [...QUIET, 100]]) {
      await refuse([wrong, 1], /a list of exactly 8 whole numbers from 0 to 3328/);
    }
    for (const wrong of [-1, 3329, 1.5, true, '100', null]) {
      await refuse([QUIET.with(6, wrong as number), 1], /offset at position 6 is not a whole number from 0 to 3328/);
    }
    for (const wrong of [0, -1, 2.5, true, '4', null, 2 ** 53]) {
      await refuse([QUIET, wrong], /number of timings must be a whole number, 1 or more/);
    }
    for (const argument of ['please', 0, [1], null]) {
      await expect(createTimingRecoveryChallenge().oracles.info!(argument as never)).rejects.toThrow(/nothing between the parentheses/);
    }
    const edges = createTimingRecoveryChallenge({ secret: SECRET });
    expect(await ask(edges, 'vulnerable', QUIET.with(0, 0).with(1, 3328), 1)).toHaveLength(1);
  });

  it('allows 640 timings on both paths together and eight free info calls', async () => {
    const game = createTimingRecoveryChallenge({ secret: SECRET });
    for (let call = 0; call < INFO_LIMIT; call += 1) await game.oracles.info!([]);
    expect(await ask(game, 'vulnerable', QUIET, 300)).toHaveLength(300);
    expect(await ask(game, 'patched', QUIET, 340)).toHaveLength(340);
    await expect(ask(game, 'patched', QUIET, 1)).rejects.toThrow(/allows 640 queries in total.*brings your total to 641/);
    await expect(ask(createTimingRecoveryChallenge(), 'vulnerable', QUIET, 641)).rejects.toThrow(/Over budget/);
    const curious = createTimingRecoveryChallenge();
    for (let call = 0; call < INFO_LIMIT; call += 1) await curious.oracles.info!([]);
    await expect(curious.oracles.info!([])).rejects.toThrow(/at most 8 calls/);
  });

  it('records the secret, the answer and the timings of both paths', async () => {
    const game = createTimingRecoveryChallenge({ secret: SECRET });
    await ask(game, 'vulnerable', QUIET, 5);
    await ask(game, 'vulnerable', QUIET, 2);
    await ask(game, 'patched', QUIET, 3);
    expect((await answer(game, SECRET.with(0, -1))).record).toEqual({
      target: 'cortex-a7',
      secret: SECRET,
      returned: SECRET.with(0, -1),
      right: 7,
      timings_vulnerable: 7,
      timings_patched: 3,
    });
  });

  it('averages out the noise as the worked solution expects', () => {
    // Independent noise would give a standard deviation of 13.9 cycles for one time. The lab's sequence
    // is spread more evenly, so an average of 32 times is well within 5 cycles of its true value.
    const quiet = deviceCoefficients(SECRET, QUIET);
    const averages = Array.from({ length: 40 }, () => mean(timeConversions('vulnerable', quiet, 32)));
    expect(Math.max(...averages.map((value) => Math.abs(value - 11_296)))).toBeLessThan(5);
    const single = timeConversions('vulnerable', quiet, 400);
    expect(single.some((value) => value > 11_306)).toBe(true); // one time alone can look like a slow one
  });

  it('gives the same message bits on both paths, so only the time differs', async () => {
    const { polyTomsgPatched, polyTomsgVulnerable } = await import('../implementations');
    expect(BARRETT_INV_Q).toBe(1_290_168);
    for (const { offsets } of requests) {
      const coefficients = deviceCoefficients(SECRET, offsets);
      expect(polyTomsgPatched(coefficients).msg).toEqual(polyTomsgVulnerable(coefficients).msg);
    }
  });
});
