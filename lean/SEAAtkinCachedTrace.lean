import SEAAtkinCachedOrbit
import SEAAtkinFiberToTrace
import SEAAtkinGcdCheck

set_option autoImplicit false

/-! Trace retention from the cached, source-shaped Atkin Frobenius checks.
The specialized eta norm and its one-step Frobenius law remain explicit
geometric premises. -/
namespace Cryptopals.SEAAtkinCachedTrace

open Polynomial Matrix SEAAtkinCompanion SEAAtkinCachedOrbit SEAAtkinCandidateScan
open SEAPrimeProjectiveLines

theorem eta_retains_from_exact_orbits
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (determinantNonzero : a * d - b * c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (exactOrbitAll : ∀ s : Option (ZMod ell),
      Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p))
        (etaValue s) = order)
    (squarefreeCheck :
      IsUnit (EuclideanDomain.gcd fiber (derivative fiber)))
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a + d ∈ candidates ell (a * d - b * c) order := by
  have exactOrbit := exactOrbitAll direction
  have separable := SEAAtkinGcdCheck.separable_of_unit_gcd
    fiber squarefreeCheck
  have etaInjective := SEAAtkinFiberToTrace.separable_norm_injective
    p ell K fiber etaValue separable norm
  have compatible (k : Nat) (s : Option (ZMod ell)) :
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d k s) =
        (etaValue s) ^ (Nat.card (ZMod p)) ^ k := by
    rw [SEAAtkinProjectiveCoordinate.power_image_eq_iterate
      a b c d k s determinantNonzero]
    induction k with
    | zero => simp
    | succ k ih =>
        rw [Function.iterate_succ_apply', frobeniusStep, ih]
        simp only [pow_succ, pow_mul]
  have twoNonzero : (2 : ZMod ell) ≠ 0 := by
    intro zero
    have divides : ell ∣ 2 := (ZMod.natCast_eq_zero_iff 2 ell).mp zero
    have smaller : ell ≤ 2 := Nat.le_of_dvd (by decide) divides
    omega
  have noFixed (s : Option (ZMod ell)) :
      SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s ≠ s := by
    intro fixed
    have orbit := exactOrbitAll s
    have powerFixed : (etaValue s) ^ Nat.card (ZMod p) = etaValue s := by
      have step := frobeniusStep s
      rw [fixed] at step
      exact step.symm
    have period := (SEAAtkinFiberOrbit.frobenius_period_iff_power
      (F := ZMod p) (K := K) (etaValue s) 1).mpr (by simpa using powerFixed)
    have divides : order ∣ 1 := by
      rw [← orbit]
      exact period.minimalPeriod_dvd
    have small : order ≤ 1 := Nat.le_of_dvd (by decide) divides
    omega
  have nonsquare : ¬ IsSquare ((a + d) ^ 2 - 4 * (a * d - b * c)) := by
    intro square
    obtain ⟨s, fixed⟩ := SEAAtkinFixedDirection.square_gives_fixed_direction
      a b c d twoNonzero determinantNonzero square
    exact noFixed s fixed
  let x := (representative direction).1
  let y := (representative direction).2
  have equivariant (k : Nat) :
      ((etaValue direction) ^ (Nat.card (ZMod p)) ^ k = etaValue direction) ↔
        ∃ scalar : ZMod ell, scalar ≠ 0 ∧
          (matrix a b c d) ^ k *ᵥ ![x, y] = scalar • ![x, y] := by
    constructor
    · intro powerFixed
      have valueFixed :
          etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d k direction) =
            etaValue direction := by
        rw [compatible k direction, powerFixed]
      exact (SEAAtkinProjectiveCoordinate.power_image_fixed_iff_scalar
        a b c d k direction determinantNonzero).mp
        (etaInjective valueFixed)
    · intro scalarFixed
      have directionFixed :=
        (SEAAtkinProjectiveCoordinate.power_image_fixed_iff_scalar
          a b c d k direction determinantNonzero).mpr scalarFixed
      have valueFixed := congrArg etaValue directionFixed
      rwa [compatible k direction] at valueFixed
  have period : ∃ scalar : ZMod ell, scalar ≠ 0 ∧
      (matrix a b c d) ^ order *ᵥ ![x, y] = scalar • ![x, y] := by
    apply (equivariant order).mp
    apply (SEAAtkinFiberOrbit.frobenius_period_iff_power
      (etaValue direction) order).mp
    apply Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr
    rw [exactOrbit]
  have minimal : ∀ k : Nat, 0 < k → k < order →
      ¬ ∃ scalar : ZMod ell, scalar ≠ 0 ∧
        (matrix a b c d) ^ k *ᵥ ![x, y] = scalar • ![x, y] := by
    intro k kPositive kSmall linePeriod
    have rootPeriod := (equivariant k).mpr linePeriod
    have orbitPeriod := (SEAAtkinFiberOrbit.frobenius_period_iff_power
      (etaValue direction) k).mpr rootPeriod
    have divides := orbitPeriod.minimalPeriod_dvd
    rw [exactOrbit] at divides
    exact (Nat.not_le_of_gt kSmall) (Nat.le_of_dvd kPositive divides)
  exact actual_trace_of_line_orbit_is_candidate ell a b c d x y order
    (by omega) nonsquare determinantNonzero
    (representative_nonzero direction) period minimal

theorem checked_cached_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (cachedPower fiber order) %ₘ fiber = X %ₘ fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (cachedPower fiber (order / q) - X)))
    (determinantNonzero : a * d - b * c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (squarefreeCheck :
      IsUnit (EuclideanDomain.gcd fiber (derivative fiber)))
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a + d ∈ candidates ell (a * d - b * c) order := by
  have exactOrbitAll (s : Option (ZMod ell)) :
      Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p))
        (etaValue s) = order := by
    have root := SEAAtkinFiberToTrace.norm_value_is_root
      p ell K fiber etaValue norm s
    exact checked_cached_root_has_exact_frobenius_orbit fiber
      (etaValue s) order root observed proper
  exact eta_retains_from_exact_orbits p ell K fiber
    a b c d direction order orderGreaterOne determinantNonzero
    ellGreaterTwo etaValue exactOrbitAll squarefreeCheck norm frobeniusStep

end Cryptopals.SEAAtkinCachedTrace
