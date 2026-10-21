import SEAThreeAtkinCandidate
import SEAThreeActualTorsionCharacteristic

set_option autoImplicit false
set_option maxHeartbeats 800000

namespace Cryptopals.SEAThreeAtkinMovedLine

open Polynomial
open SEAThreeEtaParameter SEAThreeGenericAutomorphism
open SEAThreeFiniteFrobenius SEAThreeEtaIndexedFrobenius
open SEAThreeProjectiveMatrixAction
open SEAAtkinProjectiveCoordinate

/-- A checked eta orbit of length greater than one moves the first
projective torsion direction under the actual Frobenius matrix. -/
theorem checked_orbit_moves_first_line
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
    powerImage
      (e (1,0)).1 (e (0,1)).1
      (e (1,0)).2 (e (0,1)).2 1 none ≠ none := by
  let e := qCoordinateFrobenius a b three
  let fiber := relationFiber (shortModel a b).j
  let eta := etaIndex a b two three notZero not1728
  let aa := (e (1,0)).1
  let bb := (e (0,1)).1
  let cc := (e (1,0)).2
  let dd := (e (0,1)).2
  have norm : fiber.map (algebraMap (ZMod p) (Ω (ZMod p))) =
      ∏ s : Option (ZMod 3), (X - C (eta s)) :=
    etaIndex_norm a b two three notZero not1728
  have step : eta (powerImage aa bb cc dd 1 none) =
      (eta none) ^ Nat.card (ZMod p) := by
    simpa only [Nat.card_eq_fintype_card] using
      (etaIndex_matrix_frobenius a b two three notZero not1728 none)
  change powerImage aa bb cc dd 1 none ≠ none
  intro fixed
  have rootOfFiber :=
    SEAAtkinFiberToTrace.norm_value_is_root
      p 3 (Ω (ZMod p)) fiber eta norm none
  have exactOrbit :=
    SEAAtkinFiberOrbit.checked_root_has_exact_frobenius_orbit
      fiber (eta none) order rootOfFiber observed proper
  have powerFixed : (eta none) ^ Nat.card (ZMod p) = eta none := by
    rw [fixed] at step
    exact step.symm
  have period :=
    (SEAAtkinFiberOrbit.frobenius_period_iff_power
      (F := ZMod p) (K := Ω (ZMod p)) (eta none) 1).mpr
        (by simpa using powerFixed)
  have divides : order ∣ 1 := by
    rw [← exactOrbit]
    exact period.minimalPeriod_dvd
  have small : order ≤ 1 := Nat.le_of_dvd (by decide) divides
  omega

/-- The sole missing input for identifying the retained Atkin matrix
trace with the integer point-count trace is the curve-specific matrix
characteristic equation. The checked orbit supplies the moved line. -/
theorem checked_orbit_trace_eq_of_characteristic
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
        (X^(Nat.card (ZMod p))^(order/q)-X)))
    (characteristic : ∀ v : ZMod 3 × ZMod 3,
      let e := qCoordinateFrobenius a b three
      e (e v) + (Nat.card (ZMod p) : ZMod 3) • v =
        ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) • e v) :
    let e := qCoordinateFrobenius a b three
    (e (1,0)).1 + (e (0,1)).2 =
      ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) := by
  exact trace_of_nonfixed_first_line
    (qCoordinateFrobenius a b three)
    (Nat.card (ZMod p) : ZMod 3)
    ((shortModel a b).toAffine.frobeniusTrace : ZMod 3)
    characteristic
    (checked_orbit_moves_first_line p a b two three
      notZero not1728 order orderGreaterOne observed proper)

end Cryptopals.SEAThreeAtkinMovedLine
