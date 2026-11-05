"""Manual stable ordering beside the host's optimized reference sort."""

from collections.abc import Sequence
from typing import Protocol, TypeVar


class CandidateObservation(Protocol):
    @property
    def candidates(self) -> Sequence[int]: ...


Observation = TypeVar("Observation", bound=CandidateObservation)


def order_restrictions(
    observations: Sequence[Observation], *, manual: bool = False,
) -> list[Observation]:
    """Descending candidate count, preserving the input order of equal keys.

    The manual route processes the source from right to left and inserts
    before the first equal or smaller key. It refines SEACrtOrderingWork.
    """
    if not manual:
        return sorted(observations, key=lambda item: -len(item.candidates))
    ordered: list[Observation] = []
    for item in reversed(observations):
        index = 0
        while index < len(ordered) and len(ordered[index].candidates) > len(item.candidates):
            index += 1
        ordered.insert(index, item)
    return ordered
