"""Recover eight secret coefficients from the time that poly_tomsg takes."""


def recover(oracle) -> list[int]:
    info = oracle.info()
    count = info["secret_coefficients"]
    print("public facts:", info)

    # One request: an offset for each secret coefficient, and the number of timings that you want.
    # The device adds offsets[i] to secret coefficient i and then runs poly_tomsg.
    offsets = [100] * count
    times = oracle.time_vulnerable(offsets, 4)
    print("offsets:", offsets)
    print("times in simulated cycles:", times)

    # TODO: replace this guess. Find offsets for which the time tells you something about the
    # secret, and decide how many timings you need for each request.
    return [1] * count
