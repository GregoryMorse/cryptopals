"""Manual Schoof-Elkies-Atkin counting with bounded, deterministic completion.

Both general branches actually contribute to reconstruction. Signed Atkin
combinations use two-list group matching with full-point collision buckets.
Ambiguous matches never establish an order: the controller tests more points,
then refines remaining restrictions with exact Schoof residues. No guessed
order, random-point success assumption, or kangaroo landing is required.

This is an executable algorithm, not a claim that the remaining modular-
function, isogeny and full controller formalization has already been completed.
Prime characteristic is a precondition; see docs/RESEARCH_PAPERS.md.
The default verified route checks every observation with independent
manual Schoof and uses deterministic CRT completion. The unchecked SEA
route remains available explicitly for performance comparisons and research.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass

from Python.Set5.arithmetic import integer_root, is_probable_prime

from .elliptic_curve import Point, WeierstrassCurve
from .number_theory import inverse
from .prime_field import SquareRootSearchExhausted, square_root_manual
from .schoof import _trace_mod_prime
from .schoof_primes import select_odd_auxiliaries
from .sea_atkin import atkin_restriction
from .sea_elkies import elkies_trace_residue
from .sea_ordering import order_restrictions
from .sea_buckets import PointBuckets
from .sea_candidates import CandidateSet, accept_restrictions
from .sea_refinement import ExactResidueCache, pending_indices


@dataclass(frozen=True)
class PrimeObservation:
    ell: int
    method: str
    candidates: tuple[int, ...]
    projective_order: int | None = None
    diagnostic: str | None = None


@dataclass(frozen=True)
class SeaCount:
    field: int
    a: int
    b: int
    order: int
    trace: int
    modulus: int
    observations: tuple[PrimeObservation, ...]
    ordinary_witness: tuple[int, int] | None
    schoof_refinements: int
    schoof_cross_checks: int
    matching_work: int
    point_attempts: int


def verify_certified_count(result: SeaCount) -> bool:
    """Independently check a completed SEA transcript with manual Schoof.

    The SEA observations may be arbitrary. The verifier recomputes every
    selected prime residue and the Hasse-width reconstruction from scratch.
    """
    field, a, b = result.field, result.a, result.b
    if field < 5 or (4 * a**3 + 27 * b * b) % field == 0:
        return False
    if not is_probable_prime(field, manual=True):
        return False
    root = integer_root(field, 2)
    bound = 2 * root + 2
    prefix = select_odd_auxiliaries(field, bound)
    if tuple(item.ell for item in result.observations) != tuple(prefix):
        return False
    if result.schoof_cross_checks != len(prefix):
        return False
    if abs(result.trace) > 2 * root + 1:
        return False
    if result.order != field + 1 - result.trace:
        return False
    modulus = 1
    for item in result.observations:
        ell = item.ell
        modulus *= ell
        residue = _trace_mod_prime(a, b, field, ell)
        if result.trace % ell != residue:
            return False
        if residue not in item.candidates:
            return False
        if any(not 0 <= candidate < ell for candidate in item.candidates):
            return False
    return result.modulus == modulus and modulus > 2 * bound


def _certify_observation(
    observation: PrimeObservation, residue: int
) -> PrimeObservation:
    """Retain a SEA set only when it contains an independent Schoof residue."""
    if residue % observation.ell in (
        candidate % observation.ell for candidate in observation.candidates
    ):
        return PrimeObservation(
            observation.ell,
            f"{observation.method}+schoof-checked",
            tuple(
                dict.fromkeys(
                    candidate % observation.ell for candidate in observation.candidates
                )
            ),
            observation.projective_order,
            observation.diagnostic,
        )
    return PrimeObservation(
        observation.ell,
        f"{observation.method}+schoof-corrected",
        (residue,),
        observation.projective_order,
        observation.diagnostic,
    )


def _combine(value: int, modulus: int, residue: int, ell: int) -> tuple[int, int]:
    period = modulus * ell
    return (
        value + modulus * ((residue - value) * inverse(modulus, ell) % ell)
    ) % period, period


def _single_and_atkin(observations):
    trace, modulus, atkin = 0, 1, []
    for observation in observations:
        if len(observation.candidates) == 1:
            trace, modulus = _combine(
                trace, modulus, observation.candidates[0], observation.ell
            )
        else:
            atkin.append(observation)
    return trace, modulus, atkin


def _combinations(group):
    values, modulus = [0], 1
    for observation in group:
        ell = observation.ell
        inv = inverse(modulus, ell)
        values = [
            (x + modulus * ((r - x) * inv % ell)) % (modulus * ell)
            for x in values
            for r in observation.candidates
        ]
        modulus *= ell
    return modulus, values


def _two_list_matches(
    curve: WeierstrassCurve,
    point: Point,
    trace: int,
    modulus: int,
    restrictions: list[PrimeObservation],
    bound: int,
    budget: int,
    *,
    manual_ordering: bool = False,
    manual_tables: bool = False,
) -> tuple[CandidateSet | None, int]:
    """All matching signed CRT lifts in [-bound,bound], or no bounded attempt.

    Returning None after a budget limit discards the incomplete match set.
    Full points, infinity, and every colliding left representative are kept.
    """
    groups: list[list[PrimeObservation]] = [[], []]
    counts = [1, 1]
    for observation in order_restrictions(restrictions, manual=manual_ordering):
        side = 0 if counts[0] <= counts[1] else 1
        groups[side].append(observation)
        counts[side] *= len(observation.candidates)
    if counts[0] + 2 * counts[1] > budget:
        return None, 0
    m1, c1 = _combinations(groups[0])
    m2, c2 = _combinations(groups[1])
    r1 = []
    for value in c1:
        r = (value - trace) * inverse(modulus * m2, m1) % m1 if m1 > 1 else 0
        r1.append(r - m1 if 2 * r > m1 else r)
    r2 = []
    for value in c2:
        r = (value - trace) * inverse(modulus * m1, m2) % m2 if m2 > 1 else 0
        r2.extend((r, r - m2))
    q = curve.scale(point, curve.prime + 1 - trace)
    g1, g2 = curve.scale(point, modulus * m2), curve.scale(point, modulus * m1)
    buckets = PointBuckets(manual=manual_tables)
    work = 0
    for r in r1:
        image = curve.add(q, curve.negate(curve.scale(g1, r)))
        buckets.append(image, r)
        work += 1
    matches = CandidateSet(manual=manual_tables)
    for right in r2:
        if work == budget:
            return None, work
        work += 1
        image = curve.scale(g2, right)
        for left in buckets.get(image):
            if work == budget:
                return None, work
            work += 1
            candidate = trace + modulus * (m2 * left + m1 * right)
            if -bound <= candidate <= bound:
                if not accept_restrictions(candidate, restrictions, manual=manual_tables):
                    raise ArithmeticError(
                        "signed CRT match violates its source restriction"
                    )
                matches.add(candidate)
    return matches, work


def count_points_sea(
    a: int,
    b: int,
    field: int,
    *,
    integer_relation: bool = False,
    matching_budget: int | None = None,
    progress: Callable[[PrimeObservation], None] | None = None,
    verify_observations: bool = True,
    manual_ordering: bool = False,
    manual_group: bool = False,
    manual_tables: bool = False,
) -> SeaCount:
    """Recover the cardinality, using both SEA branches and exact completion.

    By default, every SEA candidate set is independently checked against
    the manual Schoof residue before reconstruction. This is a slower,
    certified route; a disagreement is recorded and corrected. Set
    verify_observations=False explicitly to study the faster SEA branches.
    manual_ordering=True selects the proved manual stable ordering route.
    manual_group=True selects handwritten Euclidean inverses for all point
    additions and scalar multiplications; the default retains the reference.
    manual_tables=True uses explicit full-point bucket scans, a manual
    exact-residue map, stable integer candidate deduplication and literal restriction comparisons
    beside the efficient reference routes, preserving every collision.

    At most bitlength(p) x-coordinates are tried for matching points. The
    default two-list work budget is bitlength(p)^2. Exhausting either only
    changes which exact Schoof refinements are performed; it never makes an
    incomplete matching set a uniqueness certificate.
    """
    if field < 5 or (4 * a**3 + 27 * b * b) % field == 0:
        raise ValueError("expected a smooth curve over a prime field of at least five")
    if not is_probable_prime(field, manual=True):
        raise ValueError("SEA requires a prime field characteristic")
    bits = field.bit_length()
    budget = bits * bits if matching_budget is None else matching_budget
    if budget < 0:
        raise ValueError("matching budget must be nonnegative")
    root = integer_root(field, 2)
    bound = 2 * root + 2
    prefix = select_odd_auxiliaries(field, bound)
    curve = WeierstrassCurve(field, a % field, b % field, manual=manual_group)
    observations = []
    cross_check_residues = ExactResidueCache(manual=manual_tables)
    ordinary = None
    refinements, cross_checks, work, attempted = 0, 0, 0, 0
    points = []
    # A bounded deterministic point list; absent/low-order points cause refinement.
    if budget and not verify_observations:
        for x in range(min(field, bits)):
            attempted += 1
            try:
                y = square_root_manual(
                    x * x * x + a * x + b, field, nonresidue_budget=bits
                )
            except SquareRootSearchExhausted:
                break
            if y is not None:
                points.append((x, y))

    def resolve(*, certified_complete: bool = False):
        nonlocal work
        if verify_observations and not certified_complete:
            return None
        trace, modulus, restrictions = _single_and_atkin(observations)
        full_modulus = modulus
        for item in restrictions:
            full_modulus *= item.ell
        if modulus > 2 * bound:
            candidate = trace if trace <= bound else trace - modulus
            return candidate
        if full_modulus <= 2 * bound or not points or verify_observations:
            return None
        matches, spent = _two_list_matches(
            curve, points[0], trace, modulus, restrictions, bound, budget,
            manual_ordering=manual_ordering,
            manual_tables=manual_tables,
        )
        work += spent
        if matches is None:
            return None
        for point in points[1:]:
            if len(matches) <= 1:
                break
            tested = len(matches)
            matches.retain(lambda t: curve.scale(point, field + 1 - t) is None)
            work += tested
        return matches.single() if len(matches) == 1 else None

    def finish(trace):
        if abs(trace) > 2 * root + 1:
            raise ArithmeticError("SEA trace violates the Hasse interval")
        if any(trace % item.ell not in item.candidates for item in observations):
            raise ArithmeticError("recovered trace violates a retained restriction")
        modulus = 1
        for item in observations:
            modulus *= item.ell
        return SeaCount(
            field,
            a,
            b,
            field + 1 - trace,
            trace,
            modulus,
            tuple(observations),
            ordinary,
            refinements,
            cross_checks,
            work,
            attempted,
        )

    for ell in prefix:
        diagnostic = None
        try:
            elkies = elkies_trace_residue(
                a, b, field, ell, integer_relation=integer_relation
            )
            atkin = (
                atkin_restriction(a, b, field, ell, integer_relation=integer_relation)
                if elkies is None and ordinary is not None and field > max(7, ell)
                else None
            )
        except (ArithmeticError, ValueError) as error:
            if not verify_observations:
                raise
            elkies = atkin = None
            diagnostic = f"{type(error).__name__}: {error}"
        used_schoof = elkies is None and atkin is None
        if elkies is not None:
            item = PrimeObservation(ell, "elkies", (elkies.trace,))
        elif atkin is not None:
            item = PrimeObservation(
                ell, "atkin", atkin.candidates, atkin.projective_order
            )
        else:
            item = PrimeObservation(
                ell,
                "schoof-after-sea-error" if diagnostic else "schoof",
                (_trace_mod_prime(a, b, field, ell),),
                diagnostic=diagnostic,
            )
        if verify_observations:
            residue = (
                item.candidates[0]
                if used_schoof
                else (_trace_mod_prime(a, b, field, ell))
            )
            cross_check_residues.put(ell, residue)
            cross_checks += 1
            item = _certify_observation(item, residue)
        observations.append(item)
        if ordinary is None and len(item.candidates) == 1 and item.candidates[0] != 0:
            ordinary = ell, item.candidates[0]
        if progress is not None:
            progress(item)
        result = resolve()
        if result is not None:
            return finish(result)
    # The full exact prefix is wide enough. Resolve every remaining multivalued
    # Atkin restriction if bounded matching cannot establish a unique trace.
    pending = pending_indices(observations, verified=verify_observations, manual=manual_ordering)
    for index in pending:
        previous = observations[index]
        residue = (
            cross_check_residues.get(previous.ell)
            if verify_observations
            else (_trace_mod_prime(a, b, field, previous.ell))
        )
        observations[index] = PrimeObservation(
            previous.ell,
            "atkin+schoof",
            (residue,),
            previous.projective_order,
            previous.diagnostic,
        )
        refinements += 1
        if progress is not None:
            progress(observations[index])
        result = resolve()
        if result is not None:
            return finish(result)
    if verify_observations:
        result = resolve(certified_complete=True)
        if result is not None:
            return finish(result)
    raise ArithmeticError("complete SEA/Schoof prefix failed to determine a trace")


def main() -> None:
    """Count a prime-field curve from the command line; certify by default."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("field", type=int)
    parser.add_argument("a", type=int)
    parser.add_argument("b", type=int)
    parser.add_argument(
        "--fast",
        action="store_true",
        help="use the research SEA route without independent Schoof checks",
    )
    parser.add_argument(
        "--integer",
        action="store_true",
        help="generate eta relations over integer coefficients",
    )
    args = parser.parse_args()
    result = count_points_sea(
        args.a,
        args.b,
        args.field,
        integer_relation=args.integer,
        verify_observations=not args.fast,
        progress=lambda item: print(
            f"ell={item.ell}: {item.method} {item.candidates}",
            file=sys.stderr,
        ),
    )
    report = asdict(result)
    for key in ("field", "a", "b", "order", "trace", "modulus"):
        report[key] = str(report[key])
    report["certified"] = not args.fast
    report["integer_relation"] = args.integer
    print(json.dumps(report, separators=(",", ":")))


if __name__ == "__main__":
    main()
