import SEAThreeHostRelation
import SEAAtkinDegreeController
import SEAThreeProjectiveMatrixAction

set_option autoImplicit false
set_option maxHeartbeats 800000

namespace Cryptopals.SEAThreeHostCandidate

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaHostFiberBridge SEAEtaHostSpecialize
open SEAEtaRelationSpecialization SEAAtkinDegreeController
open SEAThreeEtaParameter SEAThreeGenericAutomorphism
open SEAThreeFiniteFrobenius SEAThreeProjectiveMatrixAction
open SEAThreeEtaIndexedNorm SEAThreeEtaIndexedFrobenius

/-- Accepted source-shaped degree checks on the exact host-generated
level-three fiber retain the trace of the genuine geometric Frobenius
matrix. The next bridge identifies it with cardinality. -/
theorem accepted_host_retains_matrix_trace
    (p : Nat) [Fact (Nat.Prime p)] (guard : 7 < p)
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
    (coeff : Nat → Nat → Int)
    (base : ∀ k < 5, coeff 0 k = if k = 0 then 1 else 0)
    (acceptedNewton : ∀ i k, 0 < i → i ≤ 4 → k < 5 →
      SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(SEAEtaPhase.hostNewtonTotal 3 1 i 5
          k (fun u v => SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 6 1 u 5 v) coeff)) i = some (coeff i k))
    (j : Int) (jMatches : (j : ZMod p) = (shortModel a b).j)
    (order : Nat)
    (acceptedOrder : sourceDegreeModel p 3
      (specializeRows p j
        (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))) = some order) :
    let e := qCoordinateFrobenius a b three
    (e (1,0)).1 + (e (0,1)).2 ∈
      SEAAtkinCandidateScan.candidates 3
        ((e (1,0)).1 * (e (0,1)).2 -
          (e (0,1)).1 * (e (1,0)).2) order := by
  let cells := specializeRows p j
    (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))
  let eta := etaIndex a b two three notZero not1728
  let e := qCoordinateFrobenius a b three
  have fiberEq : fromCoefficients (castCoefficients p cells) =
      relationFiber (shortModel a b).j := by
    simpa only [jMatches] using
      (SEAThreeHostRelation.checked_host_cells_eq_relation
        p guard coeff base acceptedNewton j)
  have norm :
      (fromCoefficients (castCoefficients p cells)).map
        (algebraMap (ZMod p) (Ω (ZMod p))) =
        ∏ s : Option (ZMod 3), (X - C (eta s)) := by
    rw [fiberEq]
    exact etaIndex_norm a b two three notZero not1728
  have step (s : Option (ZMod 3)) :
      eta (SEAAtkinProjectiveCoordinate.powerImage
        (e (1,0)).1 (e (0,1)).1
        (e (1,0)).2 (e (0,1)).2 1 s) =
        (eta s) ^ Nat.card (ZMod p) := by
    simpa only [Nat.card_eq_fintype_card] using
      (etaIndex_matrix_frobenius a b two three notZero not1728 s)
  exact source_degree_return_retains_actual_trace
    p 3 (Ω (ZMod p)) cells order acceptedOrder
    (e (1,0)).1 (e (0,1)).1
    (e (1,0)).2 (e (0,1)).2 none
    (addEquiv_pair_matrix_det_nonzero e) (by decide)
    eta norm step

end Cryptopals.SEAThreeHostCandidate
