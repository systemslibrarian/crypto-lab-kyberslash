# KyberSlash Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-kyberslash/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/timing_recovery.py` and read it. It already asks for the public facts and takes
   four timings.
2. Run it. It returns the same guess in every game, so it almost never wins.

   ```sh
   python3 run_game.py starters/timing_recovery.py
   ```

3. Change the program until it wins.
4. In your winning program, replace `time_vulnerable` with `time_patched`, and run it again.

On Windows, type `py` instead of `python3`.

## The exercise

The device keeps 8 secret coefficients, each -1, 0 or +1. You send 8 offsets. The device adds one offset
to each secret coefficient, modulo q = 3329, and runs `poly_tomsg`, which turns a polynomial with 256
coefficients into message bits. The other 248 coefficients are zero. You receive only the time of the
whole conversion.

For each of these 256 coefficients, called w, the vulnerable path divides the numerator 2w + 1664 by q.
This division takes more cycles from certain numerators on, and `oracle.info()` lists these cost steps. The
patched path uses Barrett reduction, which has one fixed cost.

One time covers all 256 divisions. Each division adds some noise: a small change that looks random. Take a
few timings of the same offsets first and see how much they differ.

| Call | What you get |
| --- | --- |
| `oracle.info()` | the public facts, with the cost steps of the division. Free, up to 8 times. |
| `oracle.time_vulnerable(offsets, count)` | a list of `count` times of the vulnerable path, in simulated cycles |
| `oracle.time_patched(offsets, count)` | the same for the patched path |

`offsets` is a list of 8 whole numbers from 0 to 3328. You may take 640 timings per game on both paths
together. Your function `recover(oracle)` returns a list of 8 numbers, each -1, 0 or 1, with coefficient 0
first. You win when all 8 are right. Every game makes a new secret. An exception, a wrong request, more than
640 timings or a wrong return type stops the run as an error. It is never counted as a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The runner keeps the game state and exposes the
oracle methods through the classroom interface. The file you select still runs with your local
account’s permissions, including its access to files and the network. Run only your own or
trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends
the whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the device, its timing model and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

All times come from a small timing model, in simulated cycles. The kit does not measure your computer or
any real library, and a result here says nothing about them.
