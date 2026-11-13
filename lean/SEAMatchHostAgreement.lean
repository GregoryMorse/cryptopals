import SEAMatchGeneratedScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Value and counter agreement of the Python/C# arithmetic schedules.
Arithmetic fees may differ; neither a budget outcome nor a returned
candidate depends on those host-specific normalization fees. -/
namespace Cryptopals.SEAMatchHostAgreement

open AffinePointArithmetic SEAGroupArithmeticWork SEAControllerFallback SEAControllerExactCompletion
open SEAMatchCandidateWork SEAMatchScanWork

def outcome (report : SEAMatchBucketScanWork.Report) : Except Unit (Option (List Int)) × Nat :=
  (report.result, report.counter)

theorem candidate_agreement (input : Parameters) (left right : Int)
    (positive : ∀ item ∈ input.observations, 0 < item.ell) :
    (SEAMatchCandidateWork.compute false input left right).result =
      (SEAMatchCandidateWork.compute true input left right).result := by
  rw [computed_result false input left right positive, computed_result true input left right positive]

theorem bucket_agreement (input : Parameters) (limit : Nat) (right : Int) (lefts : List Int)
    (counter : Nat) (accumulated : List Int) (positive : ∀ item ∈ input.observations, 0 < item.ell) :
    outcome (SEAMatchBucketScanWork.compute false input limit right lefts counter accumulated) =
      outcome (SEAMatchBucketScanWork.compute true input limit right lefts counter accumulated) := by
  induction lefts generalizing counter accumulated with
  | nil => rfl
  | cons left rest ih =>
      by_cases stopped : counter = limit
      · simp only [outcome, SEAMatchBucketScanWork.compute, stopped, ite_true]
      · have same := candidate_agreement input left right positive
        cases selected : (SEAMatchCandidateWork.compute false input left right).result with
        | error failure =>
            cases failure
            have other := same.symm
            simp only [outcome, SEAMatchBucketScanWork.compute, stopped, ite_false, selected, other]
        | ok value =>
            cases value with
            | none =>
                have other := same.symm
                simp only [outcome, SEAMatchBucketScanWork.compute, stopped, ite_false, selected, other]
                exact ih (counter+1) accumulated
            | some value =>
                have other := same.symm
                simp only [outcome, SEAMatchBucketScanWork.compute, stopped, ite_false, selected, other]
                exact ih (counter+1) (SEAIntegerSetWork.insert value accumulated).values

theorem scan_agreement (input : Parameters) (limit : Nat) (leftLookup rightLookup : Lookup) (rights : List Int)
    (counter : Nat) (accumulated : List Int) (positive : ∀ item ∈ input.observations, 0 < item.ell)
    (lookupSame : ∀ right, (leftLookup right).value = (rightLookup right).value) :
    outcome (SEAMatchScanWork.compute false input limit leftLookup rights counter accumulated) =
      outcome (SEAMatchScanWork.compute true input limit rightLookup rights counter accumulated) := by
  induction rights generalizing counter accumulated with
  | nil => rfl
  | cons right rest ih =>
      by_cases stopped : counter = limit
      · simp only [outcome, SEAMatchScanWork.compute, stopped, ite_true]
      · have membersSame : outcome (SEAMatchBucketScanWork.compute false input limit right (leftLookup right).value (counter+1) accumulated) =
            outcome (SEAMatchBucketScanWork.compute true input limit right (rightLookup right).value (counter+1) accumulated) := by
          rw [← lookupSame right]
          exact bucket_agreement input limit right _ (counter+1) accumulated positive
        have resultSame := congrArg Prod.fst membersSame
        have counterSame := congrArg Prod.snd membersSame
        dsimp only [outcome] at resultSame counterSame
        cases selected : (SEAMatchBucketScanWork.compute false input limit right (leftLookup right).value (counter+1) accumulated).result with
        | error failure =>
            cases failure
            have other := resultSame.symm
            simp only [outcome, SEAMatchScanWork.compute, stopped, ite_false, selected, other, counterSame]
        | ok values =>
            cases values with
            | none =>
                have other := resultSame.symm
                simp only [outcome, SEAMatchScanWork.compute, stopped, ite_false, selected, other, counterSame]
            | some values =>
                have other := resultSame.symm
                simp only [outcome, SEAMatchScanWork.compute, stopped, ite_false, selected, other, counterSame]
                exact ih _ values

theorem table_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (limit : Nat)
    (q g1 : (curve (a : ZMod p) (b : ZMod p)).Point) (lefts : List Int)
    (table : List (SEAPointBucketWork.Bucket (curve (a : ZMod p) (b : ZMod p)).Point)) :
    (SEAMatchingTableWork.build false p a b limit q g1 lefts table).value =
      (SEAMatchingTableWork.build true p a b limit q g1 lefts table).value := by
  induction lefts generalizing table with
  | nil => rfl
  | cons left rest ih =>
      simp only [SEAMatchingTableWork.build, SEAMatchingTableWork.left_row_value]
      exact ih _

theorem preparation_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base) :
    (SEAMatchingPreparationWork.compute false p a b point trace base observations limit).value =
      (SEAMatchingPreparationWork.compute true p a b point trace base observations limit).value := by
  have crtSame := SEACrtPreparationProgram.host_agreement trace base observations limit ready
  cases selected : (SEACrtPreparationProgram.compute true trace base observations limit).result with
  | none => simp only [SEAMatchingPreparationWork.compute, crtSame, selected]
  | some state =>
      simp only [SEAMatchingPreparationWork.compute, crtSame, selected]
      let context : SEAMatchingSetupWork.Context (curve (a : ZMod p) (b : ZMod p)).Point :=
        ⟨SEAMatchingSetupWork.qScalar p trace • point,
          SEAMatchingSetupWork.groupScalar base state.rightMod • point,
          SEAMatchingSetupWork.groupScalar base state.leftMod • point⟩
      change some (SEAMatchingPreparationWork.Prepared.mk context
        (SEAMatchingTableWork.build false p a b limit context.q context.g1 state.lefts []).value state) =
        some (SEAMatchingPreparationWork.Prepared.mk context
          (SEAMatchingTableWork.build true p a b limit context.q context.g1 state.lefts []).value state)
      rw [table_agreement]

theorem generated_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base bound : Nat)
    (observations : List Observation) (limit : Nat) (ready : PrimeReady observations base) :
    outcome (SEAMatchGeneratedScanWork.compute false p a b point trace base bound observations limit) =
      outcome (SEAMatchGeneratedScanWork.compute true p a b point trace base bound observations limit) := by
  have preparedSame := preparation_agreement p a b point trace base observations limit ready
  cases selected : (SEAMatchingPreparationWork.compute true p a b point trace base observations limit).value with
  | none => simp only [outcome, SEAMatchGeneratedScanWork.compute, preparedSame, selected]
  | some state =>
      simp only [outcome, SEAMatchGeneratedScanWork.compute, preparedSame, selected]
      apply scan_agreement _ limit _ _ state.crt.rights state.crt.lefts.length []
        (SEAMatchCongruence.ready_positives observations base ready)
      intro right
      rw [SEAMatchRightLookupWork.computed_value, SEAMatchRightLookupWork.computed_value]

end Cryptopals.SEAMatchHostAgreement
