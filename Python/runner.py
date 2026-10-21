"""Uniform command selection for every reviewed challenge set."""

import argparse
import importlib

SETS = {
    1: range(1, 9),
    2: range(9, 17),
    3: range(17, 25),
    4: range(25, 33),
    5: range(33, 41),
    6: range(41, 49),
    7: range(49, 57),
    8: range(57, 67),
}
PENDING_EPISODES = {"7.56"}


def main(set_number: int | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("episode", nargs="?")
    parser.add_argument("--set", type=int, choices=[set_number] if set_number else SETS)
    parser.add_argument(
        "--all", action="store_true", help="Check all selected challenges"
    )
    args = parser.parse_args()
    selected = args.set or set_number
    sets = {selected: SETS[selected]} if selected else SETS
    episodes = [
        f"{number}.{challenge}"
        for number, challenges in sets.items()
        for challenge in challenges
    ]
    if args.episode is not None and args.episode not in episodes:
        parser.error("Select a reviewed challenge: " + ", ".join(episodes))
    if args.all:
        for episode in episodes:
            set_id, challenge = episode.split(".")
            module = importlib.import_module(
                f"Python.Set{set_id}.Solution{set_id}_{challenge}"
            )
            if not getattr(module, f"challenge{challenge}")():
                raise SystemExit(f"{episode}: failed")
            if episode in PENDING_EPISODES:
                print(f"{episode}: pending statistical recovery")
            else:
                print(f"{episode}: passed")
    else:
        episode = args.episode or episodes[0]
        set_id, challenge = episode.split(".")
        importlib.import_module(
            f"Python.Set{set_id}.Solution{set_id}_{challenge}"
        ).main()
