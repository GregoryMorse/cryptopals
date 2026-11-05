"""Candidate sets with efficient reference and stable manual routes."""

from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import Protocol


class Restriction(Protocol):
    @property
    def ell(self) -> int: ...

    @property
    def candidates(self) -> Sequence[int]: ...


def accept_restrictions(value: int, restrictions: Iterable[Restriction], *, manual: bool = False) -> bool:
    if not manual:
        return all(value % item.ell in item.candidates for item in restrictions)
    for item in restrictions:
        residue = value % item.ell
        found = False
        for candidate in item.candidates:
            if candidate == residue:
                found = True
                break
        if not found:
            return False
    return True


class CandidateSet:
    def __init__(self, *, manual: bool = False) -> None:
        self._manual = manual
        self._ordered: list[int] = []
        self._reference: set[int] = set()

    def __len__(self) -> int:
        return len(self._ordered) if self._manual else len(self._reference)

    def __iter__(self) -> Iterator[int]:
        return iter(self._ordered) if self._manual else iter(self._reference)

    def __contains__(self, value: int) -> bool:
        if self._manual:
            for previous in self._ordered:
                if previous == value:
                    return True
            return False
        return value in self._reference

    def add(self, value: int) -> None:
        if self._manual:
            if value not in self:
                self._ordered.append(value)
        else:
            self._reference.add(value)

    def retain(self, predicate: Callable[[int], bool]) -> None:
        if self._manual:
            self._ordered = [value for value in self._ordered if predicate(value)]
        else:
            self._reference = {value for value in self._reference if predicate(value)}

    def single(self) -> int:
        if len(self) != 1:
            raise ValueError("expected exactly one candidate")
        return self._ordered[0] if self._manual else next(iter(self._reference))
