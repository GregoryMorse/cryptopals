"""Full-point collision buckets with reference and manual lookup routes."""

from .elliptic_curve import Point


class PointBuckets:
    """Keep every representative at a point, in original insertion order."""

    def __init__(self, *, manual: bool = False) -> None:
        self._manual = manual
        self._bindings: list[tuple[Point, list[int]]] = []
        self._lookup: dict[Point, list[int]] = {}

    def append(self, point: Point, value: int) -> None:
        if self._manual:
            for key, values in self._bindings:
                if key == point:
                    values.append(value)
                    return
            self._bindings.append((point, [value]))
        else:
            self._lookup.setdefault(point, []).append(value)

    def get(self, point: Point) -> list[int] | tuple[()]:
        if self._manual:
            for key, values in self._bindings:
                if key == point:
                    return values
            return ()
        return self._lookup.get(point, ())
