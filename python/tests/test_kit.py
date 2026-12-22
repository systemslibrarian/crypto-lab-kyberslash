"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "timing-recovery.json").read_text(encoding="utf-8"))
SECRET = FIXTURE["secret"]
REQUESTS = FIXTURE["requests_in_order_from_the_start_of_the_noise_sequence"]
QUIET = [100] * 8
EXERCISE = "timing-recovery"


def fixed_game():
    return oracle.Game(EXERCISE, secret=SECRET, noise_start=0)


def changed(values, position, value):
    return values[:position] + [value] + values[position + 1:]


def program(path, change=None):
    """Load a program of the kit, or a changed copy of it."""
    source = (ROOT / path).read_text(encoding="utf-8")
    for before, after in change or ():
        assert source.count(before) == 1, before
        source = source.replace(before, after)
    with tempfile.TemporaryDirectory() as folder:
        copy = Path(folder) / Path(path).name
        copy.write_text(source, encoding="utf-8")
        return run_game.load_program(copy)


class ModelTests(unittest.TestCase):
    def test_the_separately_computed_times_are_reproduced(self):
        game = fixed_game()
        for request in REQUESTS:
            self.assertEqual(game.time_vulnerable(request["offsets"], len(request["times"])), request["times"])
            coefficients = oracle.device_coefficients(SECRET, request["offsets"])
            self.assertEqual(oracle.OVERHEAD + sum(map(oracle.division_cost, coefficients)), request["cycles_without_noise"])
        for request in REQUESTS:
            self.assertEqual(game.time_patched(request["offsets"], 2), [request["patched"]] * 2)
        for coefficient, cycles in FIXTURE["cost_by_coefficient"]:
            self.assertEqual(oracle.division_cost(coefficient), cycles, coefficient)

    def test_the_two_probes_separate_the_three_secret_values(self):
        pairs = {s: [oracle.division_cost(s + offset) for offset in (832, 833)] for s in oracle.SECRET_VALUES}
        self.assertEqual(pairs, {-1: [40, 40], 0: [40, 60], 1: [60, 60]})
        self.assertEqual({oracle.division_cost(s + 100) for s in oracle.SECRET_VALUES}, {40})

    def test_averages_of_32_times_are_close_to_the_true_time(self):
        for start in range(5):
            noise = oracle.Noise(start * 2**29)
            for _ in range(4):
                times = oracle.vulnerable_times([0] * 256, 32, noise)
                self.assertLess(abs(sum(times) / 32 - 11_296), 5)

    def test_a_secret_follows_the_distribution_of_the_lab(self):
        secrets = [oracle.deal_secret() for _ in range(2000)]
        for value, share in ((-1, 5 / 16), (0, 6 / 16), (1, 5 / 16)):
            count = sum(secret.count(value) for secret in secrets)
            self.assertLess(abs(count / 16_000 - share), 0.025)  # more than six standard deviations
        self.assertGreater(len(set(map(tuple, secrets))), 1000)
        # The exact chance of a constant answer, from all 16 values of the four random bits.
        for value, (part, whole) in FIXTURE["chance_of_a_constant_answer"].items():
            bits = [(b & 1) + (b >> 1 & 1) - (b >> 2 & 1) - (b >> 3 & 1) for b in range(16)]
            hits = sum((d > 0) - (d < 0) == int(value) for d in bits)
            self.assertEqual(hits**8 * whole, part * 16**8)


class GameTests(unittest.TestCase):
    def test_info_gives_the_public_facts_and_nothing_else(self):
        self.assertEqual(fixed_game().info(), {
            "q": 3329, "coefficients": 256, "secret_coefficients": 8, "secret_values": [-1, 0, 1],
            "cost_steps": [{"numerator": 3329, "extra_cycles": 20}, {"numerator": 4096, "extra_cycles": 2}, {"numerator": 8192, "extra_cycles": 1}],
            "timing_budget": 640,
        })
        self.assertEqual([name for name in dir(fixed_game()) if not name.startswith("_")],
                         ["finish", "info", "time_patched", "time_vulnerable"])

    def test_every_game_has_a_new_secret_and_new_noise(self):
        games = [oracle.create_game(EXERCISE) for _ in range(40)]
        self.assertGreater(len({tuple(game._secret) for game in games}), 30)
        self.assertEqual(len({game._noise.state for game in games}), 40)
        with self.assertRaisesRegex(ValueError, "choose one of: timing-recovery"):
            oracle.create_game("other")

    def test_all_eight_coefficients_must_be_right(self):
        result = fixed_game().finish(SECRET)
        self.assertEqual((result.won, result.title), (True, "All 8 coefficients recovered"))
        for position in range(8):
            result = fixed_game().finish(changed(SECRET, position, 1 if SECRET[position] == 0 else 0))
            self.assertEqual((result.won, result.title), (False, "7 of 8 coefficients right"))
            self.assertIn(f"Wrong position, counted from 0: {position}.", result.detail)
        # The page receives 1.0 as the number 1, so both accept it.
        self.assertTrue(fixed_game().finish(tuple(float(value) for value in SECRET)).won)

    def test_the_result_names_the_timings_and_the_reason(self):
        game = fixed_game()
        game.time_vulnerable(QUIET, 600)
        game.time_patched(QUIET, 32)
        self.assertEqual(game.finish(SECRET).detail, "The secret was [1, 0, -1, 1, 0, -1, 0, 1]. You used 632 of 640 timings: 600 on the vulnerable path and 32 on the patched path.")
        zeros = [0] * 8
        self.assertEqual(fixed_game().finish(zeros), oracle.Result(False, "3 of 8 coefficients right", "The secret was [1, 0, -1, 1, 0, -1, 0, 1], and your answer was [0, 0, 0, 0, 0, 0, 0, 0]. Wrong positions, counted from 0: 0, 2, 3, 5, 7. Your program took no timings, so it could only guess."))
        for path, says in (("vulnerable", "Check first for which secret values each offset reaches a cost step"), ("patched", "Its time never changes")):
            game = fixed_game()
            getattr(game, f"time_{path}")(QUIET, 1)
            self.assertIn(says, game.finish(zeros).detail)

    def test_wrong_answers_are_errors(self):
        for wrong in (None, 7, "10-110-101", bytes(8), {"0": 1}):
            with self.assertRaisesRegex(TypeError, "must return a list of 8 numbers, each -1, 0 or 1"):
                fixed_game().finish(wrong)
        for length in (0, 7, 9):
            with self.assertRaisesRegex(ValueError, f"must return exactly 8 numbers, but your list has {length}"):
                fixed_game().finish([0] * length)
        for wrong in (2, -2, 0.5, True, False, None, "1", [1]):
            with self.assertRaisesRegex(ValueError, "The item at position 3 of your list is not -1, 0 or 1"):
                fixed_game().finish(changed(SECRET, 3, wrong))

    def test_wrong_requests_are_errors(self):
        for path in ("vulnerable", "patched"):
            for arguments in ((), (QUIET,), (5,), (QUIET, 1, 1)):
                with self.assertRaisesRegex(ValueError, rf"Call oracle.time_{path}\(offsets, count\) with two values"):
                    getattr(fixed_game(), f"time_{path}")(*arguments)
            for wrong in (100, bytes(8), QUIET[1:], QUIET + [100]):
                with self.assertRaisesRegex(ValueError, "a list of exactly 8 whole numbers from 0 to 3328"):
                    getattr(fixed_game(), f"time_{path}")(wrong, 1)
            for wrong in (-1, 3329, 1.5, True, "100", None):
                with self.assertRaisesRegex(ValueError, "offset at position 6 is not a whole number from 0 to 3328"):
                    getattr(fixed_game(), f"time_{path}")(changed(QUIET, 6, wrong), 1)
            for wrong in (0, -1, 2.5, True, "4", None, 2**53):
                with self.assertRaisesRegex(ValueError, "number of timings must be a whole number, 1 or more"):
                    getattr(fixed_game(), f"time_{path}")(QUIET, wrong)
        for arguments in (("please",), (0,), ([1],), (None,), (1, 2)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                fixed_game().info(*arguments)
        self.assertEqual(len(fixed_game().time_vulnerable((0, 3328.0, 1, 2, 3, 4, 5, 6), 2.0)), 2)
        # The page cannot tell f([offsets, count]) from f(offsets, count), so both accept it.
        self.assertEqual(fixed_game().time_patched([QUIET, 2]), [4128, 4128])

    def test_640_timings_on_both_paths_together(self):
        game = fixed_game()
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        game = fixed_game()
        self.assertEqual((len(game.time_vulnerable(QUIET, 300)), len(game.time_patched(QUIET, 340))), (300, 340))
        with self.assertRaisesRegex(RuntimeError, "allows 640 queries in total.*with 1 input brings your total to 641"):
            game.time_patched(QUIET, 1)
        with self.assertRaisesRegex(RuntimeError, "Over budget.*with 641 inputs"):
            fixed_game().time_vulnerable(QUIET, 641)
        # Several calls on one path add up too.
        for path in ("vulnerable", "patched"):
            game = fixed_game()
            measure = getattr(game, f"time_{path}")
            measure(QUIET, 320)
            measure(QUIET, 319)
            self.assertIn(f"639 on the {path} path", game.finish(SECRET).detail)
            measure(QUIET, 1)
            with self.assertRaisesRegex(RuntimeError, "brings your total to 641"):
                measure(QUIET, 1)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_reads_nothing_on_the_patched_path(self):
        start = program("solutions/timing_recovery.py")
        for _ in range(10):
            self.assertTrue(run_game.play(start(), EXERCISE).won)
        control = program("solutions/timing_recovery.py", [("measure = oracle.time_vulnerable", "measure = oracle.time_patched")])
        # A new secret of eight times -1 would be right by chance, so this secret is fixed.
        with mock.patch.object(oracle, "deal_secret", return_value=SECRET):
            result = run_game.play(control(), EXERCISE)
        self.assertFalse(result.won)
        self.assertIn("your answer was [-1, -1, -1, -1, -1, -1, -1, -1]", result.detail)
        self.assertIn("All your timings came from the patched path", result.detail)

    def test_a_program_that_awaits_its_oracle_calls_also_wins(self):
        # The quick reference on the page says that "async def" programs work, so they must work here too.
        start = program("solutions/timing_recovery.py", [
            ("def recover", "async def recover"), ("oracle.info()", "await oracle.info()"),
            ("mean(measure(parked, 4 * REPEAT))", "mean(await measure(parked, 4 * REPEAT))"),
            ("mean(measure(offsets, REPEAT))", "mean(await measure(offsets, REPEAT))"),
        ])
        self.assertTrue(run_game.play(start(), EXERCISE).won)

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "timing-recovery: 2/2 wins"), ("starters", "timing-recovery: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "timing_recovery.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
