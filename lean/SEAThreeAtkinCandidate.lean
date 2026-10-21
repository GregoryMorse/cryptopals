import SEAThreeProjectiveMatrixAction
import SEAAtkinFiberToTrace

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! The generic level-three eta norm and actual Frobenius matrix
discharge the geometric inputs of the Atkin candidate theorem. The
remaining hypotheses below are the host's checked orbit and the
Atkin discriminant branch. -/
namespace Cryptopals.SEAThreeAtkinCandidate

open Polynomial
open SEAThreeEtaParameter SEAThreeGenericAutomorphism
open SEAThreeFiniteFrobenius SEAThreeEtaIndexedFrobenius
open SEAThreeProjectiveMatrixAction
open SEAAtkinCandidateScan SEAAtkinProjectiveCoordinate

theorem generic_three_atkin_candidate
    (p : ℕ) [Fact (Nat.Prime p)]
    [DecidableEq (Ω (ZMod p))]
    (a b : ZMod p)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).IsElliptic]
    (two : (2 : Ω (ZMod p)) ≠ 0)
    (three : (3 : Ω (ZMod p)) ≠ 0)
    (notZero : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 1728)
    (direction : Option (ZMod 3))
    (order : ℕ) (positive : 0 < order)
    (observed :
      (X^(Nat.card (ZMod p))^order) %
          relationFiber (shortModel a b).j =
        X % relationFiber (shortModel a b).j)
    (proper : ∀ q : ℕ, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd
        (relationFiber (shortModel a b).j)
        (X^(Nat.card (ZMod p))^(order/q)-X))) :
    ∃ aa bb cc dd : ZMod 3,
      aa*dd-bb*cc ≠ 0 ∧
      (¬ IsSquare ((aa+dd)^2-4*(aa*dd-bb*cc)) →
        aa+dd ∈ candidates 3 (aa*dd-bb*cc) order) := by
  let e := qCoordinateFrobenius a b three
  refine ⟨(e (1,0)).1, (e (0,1)).1,
    (e (1,0)).2, (e (0,1)).2,
    addEquiv_pair_matrix_det_nonzero e, ?_⟩
  intro nonsquare
  exact SEAAtkinFiberToTrace.separable_equivariant_eta_retains_actual_trace
    p 3 (Ω (ZMod p))
    (relationFiber (shortModel a b).j)
    (e (1,0)).1 (e (0,1)).1
    (e (1,0)).2 (e (0,1)).2
    direction order positive observed proper nonsquare
    (addEquiv_pair_matrix_det_nonzero e)
    (etaIndex a b two three notZero not1728)
    (base_field_generic_fiber_separable a b three notZero not1728)
    (etaIndex_norm a b two three notZero not1728)
    (by intro s
        simpa only [Nat.card_eq_fintype_card] using
          (etaIndex_matrix_frobenius a b two three notZero not1728 s))

/-- For a checked orbit longer than one, the actual Frobenius matrix
cannot fix a projective direction. Hence its discriminant is nonsquare
and its trace survives the level-three Atkin candidate scan. -/
theorem generic_three_atkin_candidate_of_nontrivial_orbit
    (p : ℕ) [Fact (Nat.Prime p)]
    [DecidableEq (Ω (ZMod p))]
    (a b : ZMod p)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).IsElliptic]
    (two : (2 : Ω (ZMod p)) ≠ 0)
    (three : (3 : Ω (ZMod p)) ≠ 0)
    (notZero : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap (ZMod p) (Ω (ZMod p)) a)
      (algebraMap (ZMod p) (Ω (ZMod p)) b)).j ≠ 1728)
    (order : ℕ) (orderGreaterOne : 1 < order)
    (observed :
      (X^(Nat.card (ZMod p))^order) %
          relationFiber (shortModel a b).j =
        X % relationFiber (shortModel a b).j)
    (proper : ∀ q : ℕ, Nat.Prime q → q ∣ order →
      IsUnit (EuclideanDomain.gcd
        (relationFiber (shortModel a b).j)
        (X^(Nat.card (ZMod p))^(order/q)-X))) :
    let e := qCoordinateFrobenius a b three
    (e (1,0)).1 + (e (0,1)).2 ∈
      candidates 3
        ((e (1,0)).1 * (e (0,1)).2 -
          (e (0,1)).1 * (e (1,0)).2) order := by
  let e := qCoordinateFrobenius a b three
  let fiber := relationFiber (shortModel a b).j
  let eta := etaIndex a b two three notZero not1728
  let aa := (e (1,0)).1
  let bb := (e (0,1)).1
  let cc := (e (1,0)).2
  let dd := (e (0,1)).2
  have determinantNonzero : aa*dd-bb*cc ≠ 0 :=
    addEquiv_pair_matrix_det_nonzero e
  have norm : fiber.map (algebraMap (ZMod p) (Ω (ZMod p))) =
      ∏ s : Option (ZMod 3), (X - C (eta s)) :=
    etaIndex_norm a b two three notZero not1728
  have step (s : Option (ZMod 3)) :
      eta (powerImage aa bb cc dd 1 s) =
        (eta s) ^ Nat.card (ZMod p) := by
    simpa only [Nat.card_eq_fintype_card] using
      (etaIndex_matrix_frobenius a b two three notZero not1728 s)
  have noFixed (s : Option (ZMod 3)) :
      powerImage aa bb cc dd 1 s ≠ s := by
    intro fixed
    have rootOfFiber :=
      SEAAtkinFiberToTrace.norm_value_is_root
        p 3 (Ω (ZMod p)) fiber eta norm s
    have exactOrbit :=
      SEAAtkinFiberOrbit.checked_root_has_exact_frobenius_orbit
        fiber (eta s) order rootOfFiber observed proper
    have powerFixed : (eta s) ^ Nat.card (ZMod p) = eta s := by
      have h := step s
      rw [fixed] at h
      exact h.symm
    have period :=
      (SEAAtkinFiberOrbit.frobenius_period_iff_power
        (F := ZMod p) (K := Ω (ZMod p)) (eta s) 1).mpr
          (by simpa using powerFixed)
    have divides : order ∣ 1 := by
      rw [← exactOrbit]
      exact period.minimalPeriod_dvd
    have small : order ≤ 1 := Nat.le_of_dvd (by decide) divides
    omega
  have nonsquare : ¬ IsSquare ((aa+dd)^2-4*(aa*dd-bb*cc)) := by
    intro square
    obtain ⟨s, fixed⟩ :=
      SEAAtkinFixedDirection.square_gives_fixed_direction
        aa bb cc dd (by decide : (2 : ZMod 3) ≠ 0)
        determinantNonzero square
    exact noFixed s fixed
  exact SEAAtkinFiberToTrace.separable_equivariant_eta_retains_actual_trace
    p 3 (Ω (ZMod p)) fiber aa bb cc dd
    (none : Option (ZMod 3)) order (by omega)
    observed proper nonsquare determinantNonzero eta
    (base_field_generic_fiber_separable a b three notZero not1728)
    norm step

end Cryptopals.SEAThreeAtkinCandidate
