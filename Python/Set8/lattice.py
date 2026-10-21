"""Exact rational Gram--Schmidt and an educational LLL implementation."""

from collections.abc import Callable
from dataclasses import dataclass
from fractions import Fraction

from Python.Set8.rational import Rational

Scalar = Fraction | Rational


@dataclass(frozen=True)
class SizeReduction:
    row: int
    previous: int
    multiple: int


@dataclass(frozen=True)
class Swap:
    row: int


LllStep = SizeReduction | Swap


def dot(
    left: list[int] | list[Scalar], right: list[Scalar], *, manual: bool = False
) -> Scalar:
    scalar = Rational if manual else Fraction
    return sum((a * b for a, b in zip(left, right, strict=True)), scalar())


def nearest_integer(value: Scalar) -> int:
    """Round to nearest integer, with exact half cases away from zero."""
    sign = -1 if value < 0 else 1
    numerator = abs(value.numerator)
    quotient, remainder = divmod(numerator, value.denominator)
    if 2 * remainder >= value.denominator:
        quotient += 1
    return sign * quotient


def gram_schmidt(
    basis: list[list[int]],
    *,
    manual: bool = False,
) -> tuple[list[list[Scalar]], list[list[Scalar]], list[Scalar]]:
    scalar = Rational if manual else Fraction
    size = len(basis)
    if not size or any(len(row) != len(basis[0]) for row in basis):
        raise ValueError("basis must be a nonempty rectangular matrix")
    orthogonal: list[list[Scalar]] = []
    coefficients = [[scalar() for _ in range(size)] for _ in range(size)]
    norms: list[Scalar] = []
    for row, vector in enumerate(basis):
        projected = [scalar(value) for value in vector]
        for column in range(row):
            if norms[column] == 0:
                raise ValueError("basis vectors must be linearly independent")
            coefficient = dot(vector, orthogonal[column], manual=manual) / norms[column]
            coefficients[row][column] = coefficient
            projected = [
                value - coefficient * component
                for value, component in zip(projected, orthogonal[column], strict=True)
            ]
        norm = dot(projected, projected, manual=manual)
        if norm == 0:
            raise ValueError("basis vectors must be linearly independent")
        orthogonal.append(projected)
        norms.append(norm)
    return orthogonal, coefficients, norms


def lll_reduce(
    vectors: list[list[int]],
    *,
    delta: Scalar | None = None,
    trace: Callable[[LllStep], None] | None = None,
    manual: bool = False,
) -> list[list[int]]:
    """Reduce a full-rank integer row basis using the textbook LLL algorithm."""
    scalar = Rational if manual else Fraction
    delta = (
        scalar(99, 100) if delta is None else scalar(delta.numerator, delta.denominator)
    )
    if not scalar(1, 4) < delta < 1:
        raise ValueError("LLL delta must be between 1/4 and 1")
    basis = [list(vector) for vector in vectors]
    _, mu, norms = gram_schmidt(basis, manual=manual)
    index = 1
    while index < len(basis):
        for previous in range(index - 1, -1, -1):
            multiple = nearest_integer(mu[index][previous])
            if multiple:
                basis[index] = [
                    value - multiple * old
                    for value, old in zip(basis[index], basis[previous], strict=True)
                ]
                for column in range(previous):
                    mu[index][column] -= multiple * mu[previous][column]
                mu[index][previous] -= multiple
                if trace is not None:
                    trace(SizeReduction(index, previous, multiple))
        if (
            norms[index]
            >= (delta - mu[index][index - 1] * mu[index][index - 1]) * norms[index - 1]
        ):
            index += 1
        else:
            old_mu = mu[index][index - 1]
            combined_norm = norms[index] + old_mu * old_mu * norms[index - 1]
            if combined_norm == 0:
                raise ArithmeticError("LLL swap produced a zero norm")
            basis[index], basis[index - 1] = basis[index - 1], basis[index]
            for column in range(index - 1):
                mu[index][column], mu[index - 1][column] = (
                    mu[index - 1][column],
                    mu[index][column],
                )
            new_mu = old_mu * norms[index - 1] / combined_norm
            norms[index] = norms[index] * norms[index - 1] / combined_norm
            norms[index - 1] = combined_norm
            mu[index][index - 1] = new_mu
            for row in range(index + 1, len(basis)):
                old_upper = mu[row][index]
                mu[row][index] = mu[row][index - 1] - old_mu * old_upper
                mu[row][index - 1] = old_upper + new_mu * mu[row][index]
            if trace is not None:
                trace(Swap(index))
            index = max(index - 1, 1)
    return basis


def is_lll_reduced(
    basis: list[list[int]], *, delta: Scalar | None = None, manual: bool = False
) -> bool:
    scalar = Rational if manual else Fraction
    delta = (
        scalar(99, 100) if delta is None else scalar(delta.numerator, delta.denominator)
    )
    _, mu, norms = gram_schmidt(basis, manual=manual)
    return all(
        abs(mu[row][column]) <= scalar(1, 2)
        for row in range(len(basis))
        for column in range(row)
    ) and all(
        norms[index] >= (delta - mu[index][index - 1] ** 2) * norms[index - 1]
        for index in range(1, len(basis))
    )
