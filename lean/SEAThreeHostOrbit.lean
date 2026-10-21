import SEAThreeHostRelation
import SEAThreeActualTrace
import SEAAtkinDegreeController

set_option autoImplicit false
set_option maxHeartbeats 800000

namespace Cryptopals.SEAThreeHostOrbit

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaHostFiberBridge SEAEtaHostSpecialize
open SEAEtaRelationSpecialization SEAAtkinDegreeController
open SEAThreeEtaParameter SEAThreeGenericAutomorphism
open SEAThreeFiniteFrobenius SEAThreeProjectiveMatrixAction
open SEAThreeEtaIndexedNorm SEAThreeEtaIndexedFrobenius

/-- A successful source-shaped level-three Atkin degree check gives the
exact Frobenius orbit length of each genuine eta value. The input cells
are the hosts' trimmed, low-first rows after modular specialization. -/
theorem accepted_host_eta_orbit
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
        (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))) = some order)
    (s : Option (ZMod 3)) :
    Function.minimalPeriod
      (fun x : Ω (ZMod p) => x ^ Nat.card (ZMod p))
      (etaIndex a b two three notZero not1728 s) = order := by
  let cells := specializeRows p j
    (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))
  let eta := etaIndex a b two three notZero not1728
  have fiberEq : fromCoefficients (castCoefficients p cells) =
      relationFiber (shortModel a b).j := by
    simpa only [jMatches] using
      (SEAThreeHostRelation.checked_host_cells_eq_relation
        p guard coeff base acceptedNewton j)
  have norm := etaIndex_norm a b two three notZero not1728
  have rootRel : aeval (eta s)
      (relationFiber (shortModel a b).j) = 0 :=
    SEAAtkinFiberToTrace.norm_value_is_root
      p 3 (Ω (ZMod p)) (relationFiber (shortModel a b).j)
      eta norm s
  have rootCells : aeval (eta s)
      (fromCoefficients (castCoefficients p cells)) = 0 := by
    rw [fiberEq]
    exact rootRel
  exact source_degree_return_root_orbit p 3 cells order
    acceptedOrder (Ω (ZMod p)) (eta s) rootCells

end Cryptopals.SEAThreeHostOrbit
