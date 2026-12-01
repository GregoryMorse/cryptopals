"""Finite differential check of the fast and manual certificate routes."""

from itertools import product

import pytest

from Python.Set8.binary_matrix import certify_homogeneous_basis, solve_affine


def test_homogeneous_certificate_manual_and_fast_agree() -> None:
    for columns in range(5):
        for rows in product(range(1 << columns), repeat=2):
            for values in product((0, 1), repeat=2):
                try:
                    solution = solve_affine(
                        list(rows), list(values), columns, certify_rows=True
                    )
                except ValueError:
                    continue
                arguments = (
                    list(rows),
                    solution.nullspace,
                    columns,
                    solution.rank,
                    solution.free_columns,
                    solution.pivot_columns,
                    solution.pivot_rows,
                    solution.row_provenance,
                )
                certify_homogeneous_basis(*arguments)
                certify_homogeneous_basis(*arguments, manual_dot=True)


def test_manual_checker_rejects_non_kernel_vector() -> None:
    arguments = ([1], (3,), 2, 1, (1,), (0,), (1,), (1,))
    with pytest.raises(ArithmeticError, match="violates an equation"):
        certify_homogeneous_basis(*arguments, manual_dot=True)
