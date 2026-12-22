/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/timing-recovery.ts';
export const testFile = 'src/challenge/timing-recovery.test.ts';

const pinned = 'pins the limits and discloses the public facts and nothing else';
const computed = 'reproduces the separately computed times on both paths';
const added = 'adds each offset to its own secret coefficient modulo q and leaves the rest at zero';
const target = 'simulates the Cortex-A7 whatever the page shows, and leaves the page as it was';
const attacked = 'is won by the two probes in fresh games, and the patched path gives the program nothing';
const newGame = 'takes a new secret from the lab for every game';
const threshold = 'needs all eight coefficients, and one wrong number loses';
const explained = 'explains a win and every kind of loss in plain words';
const answers = 'stops the game on an answer that is not eight numbers of -1, 0 or 1';
const misuse = 'stops the game on a wrong request';
const limits = 'allows 640 timings on both paths together and eight free info calls';
const recorded = 'records the secret, the answer and the timings of both paths';

export const mutations = [
  // The win rule.
  { name: 'one wrong coefficient still wins', owner: threshold,
    before: 'won: wrong.length === 0', after: 'won: wrong.length <= 1' },
  { name: 'one right coefficient is enough', owner: threshold,
    before: 'won: wrong.length === 0', after: 'won: wrong.length < secret.length' },
  { name: 'the sign of a coefficient does not matter', owner: threshold,
    before: 'answer[position] === value', after: 'Math.abs(answer[position]!) === Math.abs(value)' },
  { name: 'the last coefficient is never compared', owner: threshold,
    before: 'const wrong = secret.flatMap(', after: 'const wrong = secret.slice(0, -1).flatMap(' },
  { name: 'every finished game is a win', owner: attacked,
    before: '        won,\n        ...explainRecovery', after: '        won: true,\n        ...explainRecovery' },

  // What each game draws.
  { name: 'every game has the same secret', owner: newGame,
    before: 'options.secret ?? dealSecret()', after: 'options.secret ?? [1, 0, -1, 1, 0, -1, 0, 1]' },
  { name: 'the secret is always zero', owner: newGame,
    before: 'return [...generateSecretKey().coeffs.slice(0, SECRET_COEFFICIENTS)];', after: 'return Array<number>(SECRET_COEFFICIENTS).fill(0);' },
  { name: 'the secret has one value less', owner: newGame,
    before: 'coeffs.slice(0, SECRET_COEFFICIENTS)]', after: 'coeffs.slice(0, SECRET_COEFFICIENTS)].map(Math.abs)' },
  { name: 'fewer secret coefficients than the page says', owner: pinned,
    before: 'export const SECRET_COEFFICIENTS = 8', after: 'export const SECRET_COEFFICIENTS = 7' },

  // What the device does.
  { name: 'the secret does not reach the device', owner: added,
    before: '(offsets[position]! + value + KYBER_PARAMS.q)', after: '(offsets[position]! + KYBER_PARAMS.q)' },
  { name: 'the secret is subtracted from the offset', owner: added,
    before: '(offsets[position]! + value + KYBER_PARAMS.q)', after: '(offsets[position]! - value + KYBER_PARAMS.q)' },
  { name: 'the sum is not reduced modulo q', owner: added,
    before: 'value + KYBER_PARAMS.q) % KYBER_PARAMS.q', after: 'value) % (2 * KYBER_PARAMS.q)' },
  { name: 'the other coefficients are not zero', owner: added,
    before: 'new Int16Array(KYBER_PARAMS.n)', after: 'new Int16Array(KYBER_PARAMS.n).fill(1)' },
  { name: 'the first offset goes to every coefficient', owner: added,
    before: '(offsets[position]! + value', after: '(offsets[0]! + value' },
  { name: 'the patched path runs the division', owner: computed,
    before: "path === 'vulnerable' ? polyTomsgVulnerable : polyTomsgPatched", after: 'polyTomsgVulnerable' },
  { name: 'the vulnerable path runs the fix', owner: computed,
    before: "path === 'vulnerable' ? polyTomsgVulnerable : polyTomsgPatched", after: 'polyTomsgPatched' },
  { name: 'the two oracle methods are exchanged', owner: computed,
    before: "      time_vulnerable: timed('vulnerable'),\n      time_patched: timed('patched'),",
    after: "      time_vulnerable: timed('patched'),\n      time_patched: timed('vulnerable')," },
  { name: 'one time is repeated instead of measured again', owner: computed,
    before: 'Array.from({ length: count }, () => convert(coefficients).totalCycles)', after: 'Array<number>(count).fill(convert(coefficients).totalCycles)' },
  { name: 'the game times the target that the page shows', owner: target,
    before: '  setActivePlatform(TARGET);\n', after: '' },
  { name: 'the game changes the target of the page', owner: target,
    before: '    setActivePlatform(shown);\n', after: '' },
  { name: 'the game simulates the other processor', owner: pinned,
    before: "TARGET: Platform = 'cortex-a7'", after: "TARGET: Platform = 'cortex-m4'" },

  // The limits.
  { name: 'more timings than the page says', owner: limits,
    before: 'export const TIMING_BUDGET = 640', after: 'export const TIMING_BUDGET = 641' },
  { name: 'many timings in one call count as one', owner: limits,
    before: 'readRequest(argument, path).count,', after: 'Math.min(readRequest(argument, path).count, 1),' },
  { name: 'timings are free', owner: limits,
    before: '    counted: true,\n', after: '    counted: false,\n' },
  { name: 'more info calls than the page says', owner: limits,
    before: 'export const INFO_LIMIT = 8', after: 'export const INFO_LIMIT = 9' },
  { name: 'info calls use up the timings', owner: limits,
    before: '        counted: false,\n', after: '        counted: true,\n' },

  // What info() tells.
  { name: 'info gives the wrong modulus', owner: pinned,
    before: 'q: KYBER_PARAMS.q,', after: 'q: KYBER_PARAMS.q - 1,' },
  { name: 'info gives the wrong number of coefficients', owner: pinned,
    before: 'coefficients: KYBER_PARAMS.n,', after: 'coefficients: KYBER_PARAMS.n / 2,' },
  { name: 'info gives the wrong number of secret coefficients', owner: pinned,
    before: 'secret_coefficients: SECRET_COEFFICIENTS,', after: 'secret_coefficients: SECRET_COEFFICIENTS + 1,' },
  { name: 'info leaves out a possible secret value', owner: pinned,
    before: 'secret_values: [...SECRET_VALUES]', after: 'secret_values: SECRET_VALUES.slice(1)' },
  { name: 'info leaves out the largest cost step', owner: pinned,
    before: 'coefficientSteps(TARGET).map(', after: 'coefficientSteps(TARGET).slice(1).map(' },
  { name: 'info gives the coefficient in place of the numerator', owner: pinned,
    before: 'numerator: step.numerator', after: 'numerator: step.coefficient' },
  { name: 'info gives the whole cost in place of the extra cycles', owner: pinned,
    before: 'extra_cycles: step.jump', after: 'extra_cycles: step.toCycles' },
  { name: 'info gives a smaller budget', owner: pinned,
    before: 'timing_budget: TIMING_BUDGET', after: 'timing_budget: TIMING_BUDGET / 2' },

  // Requests.
  { name: 'an offset of q is accepted', owner: misuse,
    before: 'const highest = KYBER_PARAMS.q - 1;', after: 'const highest = KYBER_PARAMS.q;' },
  { name: 'offset 0 is refused', owner: misuse,
    before: '!isWhole(offset, 0, highest)', after: '!isWhole(offset, 1, highest)' },
  { name: 'the largest offset is refused', owner: misuse,
    before: '!isWhole(offset, 0, highest)', after: '!isWhole(offset, 0, highest - 1)' },
  { name: 'bytes are read as offsets', owner: misuse,
    before: '!Array.isArray(offsets) ||', after: 'offsets === null ||' },
  { name: 'a negative offset is accepted', owner: misuse,
    before: '!isWhole(offset, 0, highest)', after: '!isWhole(offset, -1, highest)' },
  { name: 'fractions are accepted', owner: misuse,
    before: 'Number.isSafeInteger(value)', after: "typeof value === 'number'" },
  { name: 'too many offsets are accepted', owner: misuse,
    before: 'offsets.length !== SECRET_COEFFICIENTS', after: 'offsets.length < SECRET_COEFFICIENTS' },
  { name: 'too few offsets are accepted', owner: misuse,
    before: 'offsets.length !== SECRET_COEFFICIENTS', after: 'offsets.length > SECRET_COEFFICIENTS' },
  { name: 'zero timings are accepted', owner: misuse,
    before: '!isWhole(count, 1, Number.MAX_SAFE_INTEGER)', after: '!isWhole(count, 0, Number.MAX_SAFE_INTEGER)' },
  { name: 'a third argument is ignored', owner: misuse,
    before: 'argument.length !== 2', after: 'argument.length < 2' },
  { name: 'info accepts an argument', owner: misuse,
    before: '!Array.isArray(argument) || argument.length > 0', after: '!Array.isArray(argument)' },
  { name: 'info accepts text as an argument', owner: misuse,
    before: '!Array.isArray(argument) || argument.length > 0', after: 'Array.isArray(argument) && argument.length > 0' },

  // Answers.
  { name: 'a long answer is accepted', owner: answers,
    before: 'raw.length !== SECRET_COEFFICIENTS', after: 'raw.length < SECRET_COEFFICIENTS' },
  { name: 'a short answer is accepted', owner: answers,
    before: 'raw.length !== SECRET_COEFFICIENTS', after: 'raw.length > SECRET_COEFFICIENTS' },
  { name: 'any number is accepted in the answer', owner: answers,
    before: '!SECRET_VALUES.includes(item as number)', after: "typeof item !== 'number'" },
  { name: 'text and bytes are read as an answer', owner: answers,
    before: '  if (!Array.isArray(raw)) {', after: '  if (raw === null) {' },

  // What the student reads.
  { name: 'the result counts the wrong coefficients as right', owner: explained,
    before: 'title: `${SECRET_COEFFICIENTS - wrong.length} of', after: 'title: `${wrong.length} of' },
  { name: 'the result counts the wrong positions from 1', owner: explained,
    before: "${wrong.join(', ')}", after: "${wrong.map((position) => position + 1).join(', ')}" },
  { name: 'the result does not say that nothing was timed', owner: explained,
    before: 'if (total === 0) reason', after: 'if (total < 0) reason' },
  { name: 'the result does not explain the patched path', owner: explained,
    before: 'else if (used.vulnerable === 0) reason', after: 'else if (used.vulnerable < 0) reason' },
  { name: 'the timings are not counted for the result', owner: recorded,
    before: '      used[path] += count;\n', after: '      used[path] = count;\n' },
  { name: 'the record shows the wrong path', owner: recorded,
    before: 'timings_patched: used.patched', after: 'timings_patched: used.vulnerable' },
  { name: 'the record counts the wrong coefficients as right', owner: recorded,
    before: 'right: SECRET_COEFFICIENTS - wrong.length', after: 'right: wrong.length' },
  { name: 'the record shows the answer as the secret', owner: recorded,
    before: 'secret: [...secret],', after: 'secret: [...answer],' },
];
