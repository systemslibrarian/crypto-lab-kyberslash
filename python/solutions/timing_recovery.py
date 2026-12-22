"""Recover eight secret coefficients from the time that poly_tomsg takes."""

import math

PARKED = 100  # an offset far below every cost step, whatever the secret coefficient is
REPEAT = 32  # timings for each offset that is tested: an average has much less noise than one time


def mean(values):
    return sum(values) / len(values)


def recover(oracle) -> list[int]:
    info = oracle.info()
    measure = oracle.time_vulnerable  # the patched path is oracle.time_patched

    # The numerator of the division is 2 * w + 1664. Find the smallest w that reaches the largest step.
    step = max(info["cost_steps"], key=lambda item: item["extra_cycles"])
    edge = math.ceil((step["numerator"] - info["q"] // 2) / 2)

    # With this offset everywhere, no secret value reaches a step. This is the time without a slow division.
    parked = [PARKED] * info["secret_coefficients"]
    quiet = mean(measure(parked, 4 * REPEAT))
    limit = quiet + step["extra_cycles"] / 2

    secret = []
    for position in range(len(parked)):
        slow = 0
        for offset in (edge - 1, edge):
            offsets = list(parked)  # change the offset of one coefficient only
            offsets[position] = offset
            if mean(measure(offsets, REPEAT)) > limit:
                slow += 1
        # -1 reaches the step with neither offset, 0 only with the second one, +1 with both.
        secret.append(slow - 1)
    return secret
