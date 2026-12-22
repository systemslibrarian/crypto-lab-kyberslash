"""The KyberSlash timing game: eight secret coefficients, and a device that tells only the time.

Every game makes a new secret: eight coefficients, each -1, 0 or +1. You send eight offsets. The
device adds one offset to each secret coefficient and runs poly_tomsg, the step that turns a
polynomial into message bits. You receive the simulated time and must find all eight coefficients.

    time_vulnerable   poly_tomsg with the division by q = 3329, whose cost depends on the numerator
    time_patched      poly_tomsg with Barrett reduction, which always costs the same

This file is a separate Python version of the game on the page. All times come from a small model
of the lab's Cortex-A7 target. Nothing here measures a real processor or a real library.
"""

import secrets
from collections import namedtuple

EXERCISES = ("timing-recovery",)
Q = 3329
COEFFICIENTS = 256
SECRET_COEFFICIENTS = 8
SECRET_VALUES = (-1, 0, 1)
TIMING_BUDGET = 640  # timings on both paths together
INFO_LIMIT = 8

# The timing model, in simulated cycles.
COST_STEPS = ((3329, 20), (4096, 2), (8192, 1))  # from this numerator on, so many extra cycles
BASE_COST = 40  # one division below all steps
PATCHED_COST = 12  # one Barrett reduction
OVERHEAD = 1056  # everything else in poly_tomsg
NOISE = 1.5  # the noise of one division lies between -1.5 and +1.5

Result = namedtuple("Result", "won title detail")


def division_cost(coefficient):
    """The cost of the division for one coefficient w. Its numerator is 2 * w + 1664."""
    numerator = 2 * coefficient + Q // 2
    return BASE_COST + sum(extra for start, extra in COST_STEPS if numerator >= start)


class Noise:
    """The lab's noise: a long fixed sequence of numbers that looks random."""

    MASK = 2**32 - 1

    def __init__(self, start):
        self.state = start

    def next_for(self, mixed):
        """The noise of the next division. `mixed` depends only on its numerator."""
        self.state = (self.state + 0x9E3779B9) & self.MASK
        value = self.state ^ mixed
        value ^= (value << 13) & self.MASK
        value ^= value >> 17
        value ^= (value << 5) & self.MASK
        return (value / self.MASK * 2 - 1) * NOISE


def as_on_the_page(number):
    """Three decimals. The page sends a whole number without a decimal point."""
    number = round(number, 3)
    return int(number) if number.is_integer() else number


def device_coefficients(secret, offsets):
    """What the device converts: offset plus secret at eight places, and zero everywhere else."""
    return [(offset + value) % Q for offset, value in zip(offsets, secret)] + [0] * (COEFFICIENTS - SECRET_COEFFICIENTS)


def vulnerable_times(coefficients, count, noise):
    """Time `count` conversions. Each one adds up 256 divisions and their noise."""
    divisions = []
    for coefficient in coefficients:
        numerator = 2 * coefficient + Q // 2
        divisions.append((division_cost(coefficient), numerator * 2654435761 % 2**32 ^ Q * 2246822519 % 2**32))
    times = []
    for _ in range(count):
        total = float(OVERHEAD)
        for cost, mixed in divisions:
            total += round(cost + noise.next_for(mixed), 3)
        times.append(as_on_the_page(total))
    return times


def patched_times(coefficients, count):
    """The patched path has one cost for every coefficient, and no noise."""
    return [OVERHEAD + len(coefficients) * PATCHED_COST] * count


def deal_secret():
    """Each coefficient: two random bits minus two other random bits, and of that only the sign."""
    secret = []
    for _ in range(SECRET_COEFFICIENTS):
        a, b, c, d = (secrets.randbelow(2) for _ in range(4))
        difference = a + b - c - d
        secret.append((difference > 0) - (difference < 0))
    return secret


def is_whole(value, lowest, highest):
    """The page receives 5.0 as the number 5, so both accept it. True and False are not numbers."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == int(value) and lowest <= value <= highest


def read_request(arguments, path):
    """Check the two arguments of a timing call. A wrong one ends the game as an error."""
    if len(arguments) == 1 and isinstance(arguments[0], (list, tuple)):
        arguments = arguments[0]  # the page cannot tell f([offsets, count]) from f(offsets, count)
    if len(arguments) != 2:
        raise ValueError(f"Call oracle.time_{path}(offsets, count) with two values: a list of {SECRET_COEFFICIENTS} offsets and the number of timings.")
    offsets, count = arguments
    if not isinstance(offsets, (list, tuple)) or len(offsets) != SECRET_COEFFICIENTS:
        raise ValueError(f"The offsets must be a list of exactly {SECRET_COEFFICIENTS} whole numbers from 0 to {Q - 1}.")
    for position, offset in enumerate(offsets):
        if not is_whole(offset, 0, Q - 1):
            raise ValueError(f"The offset at position {position} is not a whole number from 0 to {Q - 1}.")
    if not is_whole(count, 1, 2**53 - 1):
        raise ValueError("The number of timings must be a whole number, 1 or more.")
    return [int(offset) for offset in offsets], int(count)


def read_answer(answer):
    """A wrong shape is an error that stops the run. It is never counted as a wrong answer."""
    if not isinstance(answer, (list, tuple)):
        raise TypeError(f"recover(oracle) must return a list of {SECRET_COEFFICIENTS} numbers, each -1, 0 or 1. Text, bytes and single numbers are not accepted.")
    if len(answer) != SECRET_COEFFICIENTS:
        raise ValueError(f"recover(oracle) must return exactly {SECRET_COEFFICIENTS} numbers, but your list has {len(answer)}.")
    for position, item in enumerate(answer):
        if not is_whole(item, -1, 1):
            raise ValueError(f"The item at position {position} of your list is not -1, 0 or 1.")
    return [int(item) for item in answer]


def judge(secret, answer, used):
    """All eight coefficients must be right. The timings that you took point to the reason of a loss."""
    wrong = [position for position, value in enumerate(secret) if answer[position] != value]
    total = used["vulnerable"] + used["patched"]
    if not wrong:
        return Result(True, f"All {SECRET_COEFFICIENTS} coefficients recovered",
                      f"The secret was {secret}. You used {total} of {TIMING_BUDGET} timings: {used['vulnerable']} on the vulnerable path and {used['patched']} on the patched path.")
    reason = "Check first for which secret values each offset reaches a cost step. Then check whether you took enough timings: an average of many times has less noise than one time."
    if total == 0:
        reason = "Your program took no timings, so it could only guess."
    elif used["vulnerable"] == 0:
        reason = "All your timings came from the patched path. Its time never changes, so it says nothing about the secret."
    return Result(False, f"{SECRET_COEFFICIENTS - len(wrong)} of {SECRET_COEFFICIENTS} coefficients right",
                  f"The secret was {secret}, and your answer was {answer}. Wrong {'position' if len(wrong) == 1 else 'positions'}, counted from 0: {', '.join(map(str, wrong))}. {reason}")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, secret=None, noise_start=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._secret = list(secret) if secret else deal_secret()
        self._noise = Noise(secrets.randbelow(2**32) if noise_start is None else noise_start)
        self._used = {"vulnerable": 0, "patched": 0}
        self._info_calls = 0

    def info(self, *arguments):
        """The public facts. The same values every time."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        if arguments and arguments not in (([],), ((),)):  # the page cannot tell info([]) from info()
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {
            "q": Q,
            "coefficients": COEFFICIENTS,
            "secret_coefficients": SECRET_COEFFICIENTS,
            "secret_values": list(SECRET_VALUES),
            "cost_steps": [{"numerator": start, "extra_cycles": extra} for start, extra in COST_STEPS],
            "timing_budget": TIMING_BUDGET,
        }

    def _time(self, path, arguments):
        offsets, count = read_request(arguments, path)
        total = sum(self._used.values()) + count
        if total > TIMING_BUDGET:
            raise RuntimeError(f"Over budget: this game allows {TIMING_BUDGET} queries in total, and this call to oracle.time_{path} with "
                               f"{count} {'input' if count == 1 else 'inputs'} brings your total to {total}. The game ends as an error, never a win.")
        self._used[path] += count
        coefficients = device_coefficients(self._secret, offsets)
        return vulnerable_times(coefficients, count, self._noise) if path == "vulnerable" else patched_times(coefficients, count)

    def time_vulnerable(self, *arguments):
        """time_vulnerable(offsets, count): `count` times of the path that divides by q."""
        return self._time("vulnerable", arguments)

    def time_patched(self, *arguments):
        """time_patched(offsets, count): `count` times of the path with Barrett reduction."""
        return self._time("patched", arguments)

    def finish(self, answer):
        return judge(self._secret, read_answer(answer), self._used)


def create_game(exercise):
    return Game(exercise)
