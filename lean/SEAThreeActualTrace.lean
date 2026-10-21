import SEAThreeAtkinMovedLine
import SEAThreeMatrixCharacteristic

set_option autoImplicit false

namespace Cryptopals.SEAThreeActualTrace

open Polynomial
open SEAThreeEtaParameter
open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeProjectiveMatrixAction
open SEAAtkinProjectiveCoordinate

/-- For a checked nontrivial level-three eta orbit, the *actual*
geometric Frobenius matrix trace equals the integer point-count trace
modulo three. There is no host-supplied candidate trace premise. -/
theorem checked_orbit_matrix_trace_eq_cardinality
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
    (e (1,0)).1 + (e (0,1)).2 =
      ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) := by
  exact SEAThreeAtkinMovedLine.checked_orbit_trace_eq_of_characteristic
    p a b two three notZero not1728 order orderGreaterOne
    observed proper
    (SEAThreeTraceBridge.qCoordinateFrobenius_characteristic a b three)

/-- The same checked orbit identifies the matrix determinant with the
base-field size modulo three. -/
theorem checked_orbit_matrix_determinant_eq_cardinality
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
    (e (1,0)).1 * (e (0,1)).2 -
      (e (0,1)).1 * (e (1,0)).2 =
        (Nat.card (ZMod p) : ZMod 3) := by
  exact determinant_of_nonfixed_first_line
    (qCoordinateFrobenius a b three)
    (Nat.card (ZMod p) : ZMod 3)
    ((shortModel a b).toAffine.frobeniusTrace : ZMod 3)
    (SEAThreeTraceBridge.qCoordinateFrobenius_characteristic a b three)
    (SEAThreeAtkinMovedLine.checked_orbit_moves_first_line
      p a b two three notZero not1728
      order orderGreaterOne observed proper)

/-- The checked nontrivial level-three Atkin scan retains the curve's
actual cardinality trace residue, not merely an abstract matrix trace. -/
theorem checked_orbit_retains_cardinality_trace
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
    ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) ∈
      SEAAtkinCandidateScan.candidates 3
        (Nat.card (ZMod p) : ZMod 3) order := by
  have retained :=
    SEAThreeAtkinCandidate.generic_three_atkin_candidate_of_nontrivial_orbit
      p a b two three notZero not1728
      order orderGreaterOne observed proper
  have actual := checked_orbit_matrix_trace_eq_cardinality
    p a b two three notZero not1728
    order orderGreaterOne observed proper
  have determinant := checked_orbit_matrix_determinant_eq_cardinality
    p a b two three notZero not1728
    order orderGreaterOne observed proper
  dsimp only at retained actual determinant ⊢
  rw [actual] at retained
  rw [determinant] at retained
  exact retained

end Cryptopals.SEAThreeActualTrace
