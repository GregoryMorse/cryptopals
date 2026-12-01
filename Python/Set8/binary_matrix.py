"""Bit-packed linear algebra over GF(2). Rows and vectors are Python ints."""

from dataclasses import dataclass


def dot(row: int, vector: int) -> int:
    return (row & vector).bit_count() & 1


def dot_manual(row: int, vector: int, width: int) -> int:
    """Fixed-width dot product using only shifts and bit operations."""
    if width < 0 or row < 0 or vector < 0 or row >> width or vector >> width:
        raise ValueError("dot operands exceed the requested unsigned width")
    parity = 0
    for bit in range(width):
        parity = (parity + ((row >> bit) & 1) * ((vector >> bit) & 1)) % 2
    return parity


@dataclass(frozen=True)
class LinearSolution:
    particular: int
    nullspace: tuple[int, ...]
    rank: int
    free_columns: tuple[int, ...]
    pivot_columns: tuple[int, ...]
    pivot_rows: tuple[int, ...]
    row_provenance: tuple[int, ...]


def solve_affine(
    rows: list[int], values: list[int], columns: int, *, certify_rows: bool = False
) -> LinearSolution:
    if columns < 0 or len(rows) != len(values):
        raise ValueError("invalid binary system dimensions")
    mask = (1 << columns) - 1
    augmented: list[int] = []
    provenance: list[int] = []
    for index, (row, value) in enumerate(zip(rows, values, strict=True)):
        packed = (row & mask) | ((value & 1) << columns)
        if packed:
            augmented.append(packed)
            if certify_rows:
                provenance.append(1 << index)
    pivot_columns: list[int] = []
    pivot_row = 0
    for column in range(columns):
        selected = next(
            (
                index
                for index in range(pivot_row, len(augmented))
                if augmented[index] >> column & 1
            ),
            None,
        )
        if selected is None:
            continue
        augmented[pivot_row], augmented[selected] = (
            augmented[selected],
            augmented[pivot_row],
        )
        if certify_rows:
            provenance[pivot_row], provenance[selected] = (
                provenance[selected],
                provenance[pivot_row],
            )
        pivot = augmented[pivot_row]
        for index, row in enumerate(augmented):
            if index != pivot_row and (row >> column) & 1:
                augmented[index] = row ^ pivot
                if certify_rows:
                    provenance[index] ^= provenance[pivot_row]
        pivot_columns.append(column)
        pivot_row += 1
        if pivot_row == len(augmented):
            break
    for row in augmented:
        if row & mask == 0 and row >> columns & 1:
            raise ValueError("inconsistent binary linear system")
    echelon = augmented[:pivot_row]
    particular = 0
    for index, column in enumerate(pivot_columns):
        if echelon[index] >> columns & 1:
            particular |= 1 << column
    pivots = set(pivot_columns)
    nullspace = []
    free_columns = []
    for free in range(columns):
        if free in pivots:
            continue
        free_columns.append(free)
        vector = 1 << free
        for index, pivot in enumerate(pivot_columns):
            if echelon[index] >> free & 1:
                vector |= 1 << pivot
        nullspace.append(vector)
    return LinearSolution(
        particular,
        tuple(nullspace),
        len(pivot_columns),
        tuple(free_columns),
        tuple(pivot_columns),
        tuple(row & mask for row in echelon),
        tuple(provenance[:pivot_row]) if certify_rows else (),
    )


def nullspace(rows: list[int], columns: int) -> tuple[int, ...]:
    return solve_affine(rows, [0] * len(rows), columns).nullspace


def independent_rows(rows: list[int], columns: int) -> tuple[int, ...]:
    mask = (1 << columns) - 1
    basis: dict[int, int] = {}
    for original in rows:
        row = original & mask
        while row:
            pivot = row.bit_length() - 1
            if pivot in basis:
                row ^= basis[pivot]
            else:
                basis[pivot] = row
                break
    return tuple(basis[pivot] for pivot in sorted(basis, reverse=True))


def certify_homogeneous_basis(
    rows: list[int],
    vectors: tuple[int, ...],
    columns: int,
    claimed_rank: int,
    free_columns: tuple[int, ...],
    pivot_columns: tuple[int, ...],
    pivot_rows: tuple[int, ...],
    row_provenance: tuple[int, ...],
    *,
    manual_dot: bool = False,
) -> None:
    """Check source-row provenance and dual onehot minors for a kernel basis."""
    if columns < 0 or any(value < 0 or value >> columns for value in [*rows, *vectors]):
        raise ArithmeticError("binary certificate contains an out-of-range row")
    if claimed_rank + len(vectors) != columns:
        raise ArithmeticError("binary certificate has the wrong rank or nullity")
    if (
        len(pivot_columns) != claimed_rank
        or len(pivot_rows) != claimed_rank
        or len(row_provenance) != claimed_rank
        or len(set(pivot_columns)) != claimed_rank
        or any(not 0 <= pivot < columns for pivot in pivot_columns)
        or any(row < 0 or row >> columns for row in pivot_rows)
        or any(mask < 0 or mask >> len(rows) for mask in row_provenance)
    ):
        raise ArithmeticError("binary certificate has invalid pivot data")
    for index, (derived, selected_rows) in enumerate(
        zip(pivot_rows, row_provenance, strict=True)
    ):
        recomputed = 0
        while selected_rows:
            low = selected_rows & -selected_rows
            recomputed ^= rows[low.bit_length() - 1]
            selected_rows ^= low
        if recomputed != derived or any(
            (derived >> pivot) & 1 != int(index == pivot_index)
            for pivot_index, pivot in enumerate(pivot_columns)
        ):
            raise ArithmeticError("binary certificate pivot provenance or minor failed")
    if (
        len(free_columns) != len(vectors)
        or len(set(free_columns)) != len(free_columns)
        or any(not 0 <= free < columns for free in free_columns)
        or any(
            (vector >> free) & 1 != int(index == free_index)
            for index, vector in enumerate(vectors)
            for free_index, free in enumerate(free_columns)
        )
    ):
        raise ArithmeticError("binary certificate lacks a onehot free-column minor")
    if any(
        (dot_manual(row, vector, columns) if manual_dot else dot(row, vector))
        for vector in vectors
        for row in rows
    ):
        raise ArithmeticError("binary certificate vector violates an equation")


def apply_rows(rows: tuple[int, ...] | list[int], vector: int) -> int:
    result = 0
    for index, row in enumerate(rows):
        result |= dot(row, vector) << index
    return result
