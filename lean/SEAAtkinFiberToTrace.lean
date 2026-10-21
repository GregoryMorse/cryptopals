import SEAAtkinCandidateScan
import SEAAtkinFiberOrbit
import SEAAtkinProjectiveCoordinate
import SEAAtkinFixedDirection
import Mathlib.FieldTheory.Separable

set_option autoImplicit false

/-! The finite-characteristic handoff for the general Atkin branch. The
checked fiber has exact root orbits; a separable eta norm over the projective
torsion lines with a one-step Frobenius law makes those roots correspond to
the actual lines and retains the true trace. Constructing this norm and law
from the specialized modular equation remains open. -/
namespace Cryptopals.SEAAtkinFiberToTrace

open Polynomial Matrix SEAAtkinCompanion SEAAtkinCandidateScan
open SEAPrimeProjectiveLines

theorem checked_fiber_root_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (root : K)
    (a b c d x y : ZMod ell) (order : Nat) (positive : 0 < order)
    (rootOfFiber : aeval root fiber = 0)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (nonzero : x ≠ 0 ∨ y ≠ 0)
    (equivariant : ∀ k : Nat,
      (root ^ (Nat.card (ZMod p)) ^ k = root) ↔
        ∃ scalar : ZMod ell, scalar ≠ 0 ∧
          (matrix a b c d)^k *ᵥ ![x,y] = scalar • ![x,y]) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  have exactOrbit := SEAAtkinFiberOrbit.checked_root_has_exact_frobenius_orbit
    fiber root order rootOfFiber observed proper
  have period : ∃ scalar : ZMod ell, scalar ≠ 0 ∧
      (matrix a b c d)^order *ᵥ ![x,y] = scalar • ![x,y] := by
    apply (equivariant order).mp
    apply (SEAAtkinFiberOrbit.frobenius_period_iff_power root order).mp
    apply Function.isPeriodicPt_iff_minimalPeriod_dvd.mpr
    rw [exactOrbit]
  have minimal : ∀ k : Nat, 0 < k → k < order →
      ¬ ∃ scalar : ZMod ell, scalar ≠ 0 ∧
        (matrix a b c d)^k *ᵥ ![x,y] = scalar • ![x,y] := by
    intro k kPositive kSmall linePeriod
    have rootPeriod := (equivariant k).mpr linePeriod
    have orbitPeriod := (SEAAtkinFiberOrbit.frobenius_period_iff_power root k).mpr
      rootPeriod
    have divides := orbitPeriod.minimalPeriod_dvd
    rw [exactOrbit] at divides
    exact (Nat.not_le_of_gt kSmall) (Nat.le_of_dvd kPositive divides)
  exact actual_trace_of_line_orbit_is_candidate ell a b c d x y order
    positive nonsquare determinantNonzero nonzero period minimal

/-- A concrete geometric interface: the eta value of a projective torsion
direction is injective and commutes with powers of actual Frobenius. These
conditions imply the period equivalence required above, rather than taking
that equivalence as a primitive premise. The finite-field construction of
this eta value and its two properties remains to be established. -/
theorem injective_equivariant_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (root : K)
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (positive : 0 < order)
    (rootOfFiber : aeval root fiber = 0)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (etaValue : Option (ZMod ell) → K)
    (etaInjective : Function.Injective etaValue)
    (rootIsValue : root = etaValue direction)
    (frobeniusCompatible : ∀ k : Nat,
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d k direction) =
        (etaValue direction) ^ (Nat.card (ZMod p)) ^ k) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  let x := (representative direction).1
  let y := (representative direction).2
  apply checked_fiber_root_retains_actual_trace p ell K fiber root
    a b c d x y order positive rootOfFiber observed proper
    nonsquare determinantNonzero (representative_nonzero direction)
  intro k
  constructor
  · intro fixed
    have valueFixed :
        etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d k direction) =
          etaValue direction := by
      rw [frobeniusCompatible k, ← rootIsValue, fixed, rootIsValue]
    have directionFixed := etaInjective valueFixed
    exact (SEAAtkinProjectiveCoordinate.power_image_fixed_iff_scalar
      a b c d k direction determinantNonzero).mp directionFixed
  · intro scalarFixed
    have directionFixed :=
      (SEAAtkinProjectiveCoordinate.power_image_fixed_iff_scalar
        a b c d k direction determinantNonzero).mpr scalarFixed
    have valueFixed := congrArg etaValue directionFixed
    rw [frobeniusCompatible k] at valueFixed
    rwa [rootIsValue]

/-- The final geometric obligation can be stated as a **one-step** law:
the eta coordinate is injective on all projective torsion directions and
one actual Frobenius step raises its value to the cardinality of the base
field. Iteration and the complete candidate result then follow formally. -/
theorem one_step_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (root : K)
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (positive : 0 < order)
    (rootOfFiber : aeval root fiber = 0)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (etaValue : Option (ZMod ell) → K)
    (etaInjective : Function.Injective etaValue)
    (rootIsValue : root = etaValue direction)
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a+d ∈ candidates ell (a*d-b*c) order := by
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
  exact injective_equivariant_eta_retains_actual_trace p ell K fiber root
    a b c d direction order positive rootOfFiber observed proper nonsquare
    determinantNonzero etaValue etaInjective rootIsValue
    (fun k => compatible k direction)

/-- A squarefree finite-characteristic eta norm cannot assign the same
value to two different projective torsion directions. The host checks
squarefreeness; the remaining geometric step is the finite-field norm
identity itself. -/
theorem separable_norm_injective
    (p ell : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (etaValue : Option (ZMod ell) → K)
    (separable : fiber.Separable)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s))) :
    Function.Injective etaValue := by
  have mapped := separable.map (f := algebraMap (ZMod p) K)
  rw [norm] at mapped
  exact mapped.injective_of_prod_X_sub_C

theorem norm_value_is_root
    (p ell : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X]) (etaValue : Option (ZMod ell) → K)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (direction : Option (ZMod ell)) :
    aeval (etaValue direction) fiber = 0 := by
  classical
  rw [← eval_map_algebraMap, norm, eval_prod]
  apply Finset.prod_eq_zero (Finset.mem_univ direction)
  simp

theorem separable_of_derivative_gcd_one {F : Type*} [Field F] [DecidableEq F]
    (fiber : F[X])
    (checked : EuclideanDomain.gcd fiber (derivative fiber) = 1) :
    fiber.Separable := by
  apply (separable_def' fiber).mpr
  refine ⟨EuclideanDomain.gcdA fiber (derivative fiber),
    EuclideanDomain.gcdB fiber (derivative fiber), ?_⟩
  calc
    EuclideanDomain.gcdA fiber (derivative fiber) * fiber +
        EuclideanDomain.gcdB fiber (derivative fiber) * derivative fiber =
      EuclideanDomain.gcd fiber (derivative fiber) := by
        rw [EuclideanDomain.gcd_eq_gcd_ab]
        ring
    _ = 1 := checked

/-- The Atkin trace is retained from a separable eta norm and a one-step
Frobenius-compatible eta coordinate. Injectivity and root membership are
deduced from the norm, rather than posited separately. The unproved input
is the finite-characteristic isogeny-fiber norm and its Frobenius law. -/
theorem separable_equivariant_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (positive : 0 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (etaValue : Option (ZMod ell) → K)
    (separable : fiber.Separable)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  exact one_step_eta_retains_actual_trace p ell K fiber
    (etaValue direction) a b c d direction order positive
    (norm_value_is_root p ell K fiber etaValue norm direction)
    observed proper nonsquare determinantNonzero etaValue
    (separable_norm_injective p ell K fiber etaValue separable norm)
    rfl frobeniusStep

theorem gcd_checked_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (positive : 0 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (etaValue : Option (ZMod ell) → K)
    (squarefreeCheck : EuclideanDomain.gcd fiber (derivative fiber) = 1)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  exact separable_equivariant_eta_retains_actual_trace p ell K fiber
    a b c d direction order positive observed proper nonsquare
    determinantNonzero etaValue
    (separable_of_derivative_gcd_one fiber squarefreeCheck)
    norm frobeniusStep

/-- A distinct eta coordinate on every cyclic kernel makes the host's
squarefree test mathematically redundant for this trace-inclusion result.
The finite root-orbit check excludes a fixed line and hence a square
matrix discriminant. -/
theorem checked_injective_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (etaInjective : Function.Injective etaValue)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  have twoNonzero : (2 : ZMod ell) ≠ 0 := by
    intro zero
    have divides : ell ∣ 2 := (ZMod.natCast_eq_zero_iff 2 ell).mp zero
    have smaller : ell ≤ 2 := Nat.le_of_dvd (by decide) divides
    omega
  have noFixed (s : Option (ZMod ell)) :
      SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s ≠ s := by
    intro fixed
    have rootOfFiber := norm_value_is_root p ell K fiber etaValue norm s
    have exactOrbit := SEAAtkinFiberOrbit.checked_root_has_exact_frobenius_orbit
      fiber (etaValue s) order rootOfFiber observed proper
    have powerFixed : (etaValue s) ^ Nat.card (ZMod p) = etaValue s := by
      have step := frobeniusStep s
      rw [fixed] at step
      exact step.symm
    have period := (SEAAtkinFiberOrbit.frobenius_period_iff_power
      (F := ZMod p) (K := K) (etaValue s) 1).mpr (by simpa using powerFixed)
    have divides : order ∣ 1 := by
      rw [← exactOrbit]
      exact period.minimalPeriod_dvd
    have small : order ≤ 1 := Nat.le_of_dvd (by decide) divides
    omega
  have nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)) := by
    intro square
    obtain ⟨s, fixed⟩ := SEAAtkinFixedDirection.square_gives_fixed_direction
      a b c d twoNonzero determinantNonzero square
    exact noFixed s fixed
  exact one_step_eta_retains_actual_trace p ell K fiber
    (etaValue direction) a b c d direction order (by omega)
    (norm_value_is_root p ell K fiber etaValue norm direction)
    observed proper nonsquare determinantNonzero etaValue etaInjective
    rfl frobeniusStep

/-- The executable host checks the polynomial gcd. That check supplies
the injection premise of the stronger geometric theorem above. -/
theorem checked_eta_retains_actual_trace
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (fiber : (ZMod p)[X])
    (a b c d : ZMod ell) (direction : Option (ZMod ell))
    (order : Nat) (orderGreaterOne : 1 < order)
    (observed : (X^(Nat.card (ZMod p))^order) % fiber = X % fiber)
    (proper : ∀ q : Nat, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd fiber
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (ellGreaterTwo : 2 < ell)
    (etaValue : Option (ZMod ell) → K)
    (squarefreeCheck : EuclideanDomain.gcd fiber (derivative fiber) = 1)
    (norm : fiber.map (algebraMap (ZMod p) K) =
      ∏ s : Option (ZMod ell), (X - C (etaValue s)))
    (frobeniusStep : ∀ s : Option (ZMod ell),
      etaValue (SEAAtkinProjectiveCoordinate.powerImage a b c d 1 s) =
        (etaValue s) ^ Nat.card (ZMod p)) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  exact checked_injective_eta_retains_actual_trace p ell K fiber
    a b c d direction order orderGreaterOne observed proper
    determinantNonzero ellGreaterTwo etaValue
    (separable_norm_injective p ell K fiber etaValue
      (separable_of_derivative_gcd_one fiber squarefreeCheck) norm)
    norm frobeniusStep

end Cryptopals.SEAAtkinFiberToTrace
