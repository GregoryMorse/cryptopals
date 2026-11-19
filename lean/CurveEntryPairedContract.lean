import FiniteProductFailures
import CurveEntryCertifiedPrimality
import SchoofOriginalComplexity
import SEAOriginalComplexity

set_option autoImplicit false
set_option Elab.async false

/-! The two original reports on one curve, with independently supplied byte
tables. The charged work includes each report's retained-state count. -/
namespace Cryptopals.CurveEntryPairedContract

open CurveEntryRawOrderProbability (Draws SchoofReturnsOrder failures)
open SEAEntryAdmissionProbability (ReturnsOrder)
open SEAEntryByteLaw (sourceTable source_table_width)

structure Input (p : Nat) where
  schoofCsharp : Bool
  elementary : Bool
  oddOnly : Bool
  sea : SEAOriginalGeneratedEntry.Input
  matching : Option Int
  schoofSupported : schoofCsharp = true → p.size ≤ 33550335
  seaSupported : CurveCounterEntryDomains.Supported sea.csharp p matching

private def classicalInput {p : Nat} (input : Input p) :
    SchoofCheckedCounterWork.Input p (SEAObservationCurveEntry.height p input.sea.a input.sea.b) :=
  CurveOriginalSignedInputs.input input.schoofCsharp input.elementary input.oddOnly p input.sea.a input.sea.b

abbrev DrawPair (p rounds cap : Nat) := Draws p rounds cap × Draws p rounds cap

section Orders

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def combinedWork (input : Input p) (rounds cap : Nat) (bytes : DrawPair p rounds cap) : Nat :=
  SchoofOriginalComplexity.work (p := p) input.schoofCsharp input.elementary input.oddOnly
    input.sea.a input.sea.b rounds cap (sourceTable bytes.1) input.schoofSupported +
    SEAOriginalComplexity.work (p := p) input.sea input.matching rounds cap (sourceTable bytes.2)

def combinedBudget (input : Input p) (rounds cap : Nat) : Nat :=
  SchoofOriginalComplexity.coefficient *
    (SchoofOriginalComplexity.radius p input.sea.a input.sea.b rounds cap + 1) ^ 14 +
  SEAOriginalComplexity.coefficient *
    (CurveArithmeticSizeProfile.radius p input.sea.a input.sea.b input.matching
      input.sea.verification rounds cap + 1) ^ 29

theorem combined_work_bound (input : Input p) (rounds cap : Nat) (bytes : DrawPair p rounds cap) :
    combinedWork input rounds cap bytes ≤ combinedBudget input rounds cap := by
  exact Nat.add_le_add
    (SchoofOriginalComplexity.work_bound input.schoofCsharp input.elementary input.oddOnly
      input.sea.a input.sea.b rounds cap (sourceTable bytes.1) input.schoofSupported (source_table_width bytes.1))
    (SEAOriginalComplexity.work_bound input.sea input.matching rounds cap (sourceTable bytes.2)
      (source_table_width bytes.2) input.seaSupported)

theorem canonical_default_work_bound (input : Input p) (rounds cap v r c : Nat) (bytes : DrawPair p rounds cap)
    (matching : input.matching = none) (aSmall : input.sea.a.natAbs.size ≤ p.size)
    (bSmall : input.sea.b.natAbs.size ≤ p.size) (checks : input.sea.verification ≤ v)
    (admission : rounds ≤ r) (sampler : cap ≤ c) :
    combinedWork input rounds cap bytes ≤
      (SchoofOriginalComplexity.canonicalCoefficient r c + SEAOriginalComplexity.defaultCoefficient v r c) *
        (p.size + 1) ^ 58 := by
  have classicalWork := SchoofOriginalComplexity.canonical_work_bound input.schoofCsharp input.elementary
    input.oddOnly input.sea.a input.sea.b rounds cap (sourceTable bytes.1) input.schoofSupported
    (source_table_width bytes.1) aSmall bSmall
  have support : CurveCounterEntryDomains.Supported input.sea.csharp p none := matching ▸ input.seaSupported
  have seaWork := SEAOriginalComplexity.canonical_default_work_bound input.sea rounds cap v r c
    (sourceTable bytes.2) (source_table_width bytes.2) support aSmall bSmall checks admission sampler
  have classicalCoefficient : SchoofOriginalComplexity.canonicalCoefficient rounds cap ≤
      SchoofOriginalComplexity.canonicalCoefficient r c := by
    unfold SchoofOriginalComplexity.canonicalCoefficient
    exact Nat.mul_le_mul_left _ (Nat.pow_le_pow_left (by omega) 14)
  have degree := Nat.pow_le_pow_right (by omega : 0 < p.size + 1) (by decide : (14 : Nat) ≤ 58)
  unfold combinedWork
  rw [matching]
  calc
    _ ≤ _ := Nat.add_le_add (classicalWork.trans (Nat.mul_le_mul classicalCoefficient degree)) seaWork
    _ = _ := (Nat.add_mul _ _ _).symm

def succeeds (input : Input p) (rounds cap : Nat) (bytes : DrawPair p rounds cap) : Prop :=
  SchoofReturnsOrder (classicalInput input) input.schoofSupported rounds cap (sourceTable bytes.1) ∧
    ReturnsOrder p input.sea input.matching rounds cap (sourceTable bytes.2) ∧
    combinedWork input rounds cap bytes ≤ combinedBudget input rounds cap

noncomputable def badReports (input : Input p) (rounds cap : Nat) : Finset (DrawPair p rounds cap) := by
  classical
  exact Finset.univ.filter (fun bytes => ¬ succeeds input rounds cap bytes)

noncomputable def independentFailures (input : Input p) (rounds cap : Nat) :
    Finset (DrawPair p rounds cap) := by
  classical
  exact FiniteProductFailures.either
    (failures p rounds cap (SchoofReturnsOrder (classicalInput input) input.schoofSupported rounds cap))
    (failures p rounds cap (ReturnsOrder p input.sea input.matching rounds cap))

theorem joint_failure_product (input : Input p) (rounds cap : Nat) :
    badReports input rounds cap = independentFailures input rounds cap := by
  classical
  ext bytes
  simp only [badReports, independentFailures, Finset.mem_filter, Finset.mem_univ, true_and,
    FiniteProductFailures.mem_either, failures, succeeds, combined_work_bound input rounds cap bytes,
    not_and_or, not_true_eq_false, or_false]

omit [Fact (Nat.Prime p)] in
private theorem compact_room (input : Input p) :
    input.sea.csharp = true → 4 * SchoofCompactPrimeBound.cutoff p ≤ 2147483647 := by
  intro host
  have original := CurveCounterEntryDomains.selector_room input.sea.csharp p input.matching input.seaSupported host
  exact (Nat.mul_le_mul_left 4 (SchoofCompactPrimeBound.cutoff_strictly_smaller p).le).trans original

theorem joint_order_bound (input : Input p) (rounds cap bits slack : Nat)
    (positive : 0 < rounds) (roundBound : rounds ≤ 2 ^ slack) (sampleBudget : bits + 1 + slack ≤ cap)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    (badReports input rounds cap).card * 2 ^ bits ≤ Fintype.card (DrawPair p rounds cap) := by
  classical
  rw [joint_failure_product, independentFailures]
  exact FiniteProductFailures.bound_from_halves _ _ bits
    (CurveEntryRawOrderProbability.schoof_raw_order_bound (classicalInput input) input.schoofSupported
      rounds cap (bits + 1) slack positive schoofCurve roundBound sampleBudget)
    (CurveEntryRawOrderProbability.sea_raw_order_bound p input.sea input.matching rounds cap (bits + 1) slack
      positive seaCurve matching (compact_room input) roundBound sampleBudget)

theorem joint_order_128 (input : Input p) (rounds cap : Nat) (positive : 0 < rounds)
    (roundBound : rounds ≤ 256) (sampleBudget : 137 ≤ cap)
    (schoofCurve : SchoofCurveGuardWork.accepts p input.sea.a input.sea.b = true)
    (seaCurve : (SEAObservationCurveEntry.compute input.sea.csharp p input.sea.a input.sea.b).accepted = true)
    (matching : 0 ≤ SEAObservationEntryWork.matchingValue p input.matching) :
    (badReports input rounds cap).card * 2 ^ 128 ≤ Fintype.card (DrawPair p rounds cap) :=
  joint_order_bound input rounds cap 128 8 positive roundBound sampleBudget schoofCurve seaCurve matching

end Orders

noncomputable def badDecisions (leftHost rightHost : Bool) (n rounds cap : Nat)
    (leftCert rightCert : Option PrattTree.Certificate) : Finset (DrawPair n rounds cap) := by
  classical
  exact FiniteProductFailures.either
    (CurveEntryCertifiedPrimality.failures leftHost n rounds cap leftCert)
    (CurveEntryCertifiedPrimality.failures rightHost n rounds cap rightCert)

theorem joint_certified_decision_bound (leftHost rightHost : Bool) (n rounds cap bits slack : Nat)
    (leftCert rightCert : Option PrattTree.Certificate) (positive : 0 < rounds) (roundBound : rounds ≤ 2 ^ slack)
    (witnessBudget : bits + 2 ≤ 2 * rounds) (sampleBudget : bits + 2 + slack ≤ cap) :
    (badDecisions leftHost rightHost n rounds cap leftCert rightCert).card * 2 ^ bits ≤
      Fintype.card (DrawPair n rounds cap) := by
  classical
  unfold badDecisions
  exact FiniteProductFailures.bound_from_halves _ _ bits
    (CurveEntryCertifiedPrimality.full_decision_bound leftHost n rounds cap (bits + 1) slack leftCert
      positive roundBound (by omega) (by omega))
    (CurveEntryCertifiedPrimality.full_decision_bound rightHost n rounds cap (bits + 1) slack rightCert
      positive roundBound (by omega) (by omega))

theorem joint_certified_decision_128 (leftHost rightHost : Bool) (n rounds cap : Nat)
    (leftCert rightCert : Option PrattTree.Certificate) (lowRounds : 65 ≤ rounds)
    (highRounds : rounds ≤ 256) (enoughDraws : 138 ≤ cap) :
    (badDecisions leftHost rightHost n rounds cap leftCert rightCert).card * 2 ^ 128 ≤
      Fintype.card (DrawPair n rounds cap) :=
  joint_certified_decision_bound leftHost rightHost n rounds cap 128 8 leftCert rightCert
    (by omega) highRounds (by omega) enoughDraws

end Cryptopals.CurveEntryPairedContract
