import SEAThreeHostOrbit
import SEAThreeHostCandidate
import SEAThreeOrbitMatrix

set_option autoImplicit false
set_option maxHeartbeats 800000

namespace Cryptopals.SEAThreeAcceptedHostTrace

open SchoofTorsionRing SchoofIntBridge
open SEAEtaHostFiberBridge SEAEtaHostSpecialize
open SEAEtaRelationSpecialization SEAAtkinDegreeController
open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeEtaIndexedFrobenius

/-- The source-shaped accepted level-three Atkin branch retains the
actual cardinality trace. Its integer Newton guards, stored low-first
fiber, and exact accepted degree-model result are the only host inputs;
the eta norm, geometric Frobenius action, matrix trace and determinant
are discharged by the preceding proofs. -/
theorem accepted_host_retains_cardinality_trace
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
    ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) ∈
      SEAAtkinCandidateScan.candidates 3
        (Nat.card (ZMod p) : ZMod 3) order := by
  let cells := specializeRows p j
    (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))
  obtain ⟨_, _, _, orderGreaterOne, _, _, _⟩ :=
    source_degree_some p 3 cells order acceptedOrder
  have orbit := SEAThreeHostOrbit.accepted_host_eta_orbit
    p guard a b two three notZero not1728
    coeff base acceptedNewton j jMatches order acceptedOrder none
  have candidate := SEAThreeHostCandidate.accepted_host_retains_matrix_trace
    p guard a b two three notZero not1728
    coeff base acceptedNewton j jMatches order acceptedOrder
  have traceAndDet := SEAThreeOrbitMatrix.trace_and_determinant_of_eta_orbit
    p a b two three notZero not1728 order orderGreaterOne orbit
  dsimp only at candidate traceAndDet
  rcases traceAndDet with ⟨trace, determinant⟩
  rw [trace, determinant] at candidate
  exact candidate

/-- The Python-style fast cached degree model has the same sound
level-three result, because its checked returned order agrees with the
source integer-array model. -/
theorem accepted_fast_host_retains_cardinality_trace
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
    (acceptedFast : fastDegreeModel p 3
      (specializeRows p j
        (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))) = some order) :
    ((shortModel a b).toAffine.frobeniusTrace : ZMod 3) ∈
      SEAAtkinCandidateScan.candidates 3
        (Nat.card (ZMod p) : ZMod 3) order := by
  have sourceAccepted : sourceDegreeModel p 3
      (specializeRows p j
        (storedRows 4 (sourceWidth 3) (integerRow 3 coeff))) = some order := by
    simpa only [fast_degree_model_eq_source] using acceptedFast
  exact accepted_host_retains_cardinality_trace
    p guard a b two three notZero not1728 coeff base acceptedNewton
    j jMatches order sourceAccepted

end Cryptopals.SEAThreeAcceptedHostTrace
