"""Explicit refinement ordering and exact-residue maps beside host references."""

from collections.abc import Sequence

from .sea_ordering import CandidateObservation


def pending_indices(
    observations: Sequence[CandidateObservation], *, verified: bool, manual: bool = False,
) -> list[int]:
    """Visit ambiguous slots in source order or stable descending size order."""
    pending = [index for index, item in enumerate(observations) if len(item.candidates) > 1]
    if verified:
        return pending
    if not manual:
        return sorted(pending, key=lambda index: -len(observations[index].candidates))

    ordered: list[int] = []
    for index in reversed(pending):
        position = 0
        while (
            position < len(ordered)
            and len(observations[ordered[position]].candidates) > len(observations[index].candidates)
        ):
            position += 1
        ordered.insert(position, index)
    return ordered


class ExactResidueCache:
    """Insertion-ordered manual map with the efficient dictionary alternative."""

    def __init__(self, *, manual: bool = False) -> None:
        self._reference: dict[int, int] | None = None if manual else {}
        self._entries: list[tuple[int, int]] = []

    def put(self, key: int, value: int) -> None:
        if self._reference is not None:
            self._reference[key] = value
            return
        for index, (previous, _) in enumerate(self._entries):
            if previous == key:
                self._entries[index] = (key, value)
                return
        self._entries.append((key, value))

    def get(self, key: int) -> int:
        if self._reference is not None:
            return self._reference[key]
        for previous, value in self._entries:
            if previous == key:
                return value
        raise KeyError(key)
