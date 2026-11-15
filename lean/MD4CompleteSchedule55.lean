import MD4PreparationWork55
import MD4IndependentWork55
import MD4SelectorStepWork55
import MD4MeasuredAttempt55
import MD4CompleteWork55

set_option autoImplicit false
set_option Elab.async false

/-! Complete measured forward/inverse unit-step accounting. Source guards,
rejected trials/attempts and the computed zero-input fallback are retained.
Byte, bit, feed-forward, array and control operations are separate units. -/
namespace Cryptopals.MD4CompleteSchedule55

open MD4StepWork55 MD4SourceByteBridge55 MeasureTheory
abbrev Block := Vector (BitVec 32) 16
abbrev Bytes := MD4HostComplete55.Bytes
abbrev Report := MD4FiniteWork55.Report Bytes

private theorem preparation_price (block : Block) : price 1 1 (MD4PreparationWork55.run block) ≤ 4440 := by
  simpa only [price, Nat.one_mul] using MD4PreparationWork55.unit_steps block

private opaque prepared (block : Block) :
    {report : MD4StepWork55.Report (Option Block) // report.value = MD4HostProgram55.program block ∧
      price 1 1 report ≤ 4440} :=
  ⟨MD4PreparationWork55.run block, MD4PreparationWork55.result _, preparation_price _⟩

private opaque selected (block : Block) :
    {report : MD4StepWork55.Report (Option (Nat × Block)) //
      report.value = MD4HostSelector55.hostSelection block ∧ price 1 1 report ≤ 73 + 135 * (2 ^ 19 - 1)} :=
  ⟨MD4MeasuredAttempt55.project (MD4SelectorStepWork55.run block), MD4SelectorStepWork55.result block,
    (MD4MeasuredAttempt55.project_price _).le.trans (MD4SelectorStepWork55.unit_price block)⟩

private opaque checked (candidate : Bytes) :
    {report : MD4StepWork55.Report Bool // report.value = MD4HostComplete55.independentCheck candidate ∧
      price 1 1 report ≤ 2197} :=
  ⟨MD4IndependentWork55.run candidate, MD4IndependentWork55.result _, MD4IndependentWork55.unit_price _⟩

def raw (input : Bytes) : Report :=
  MD4MeasuredAttempt55.raw (prepared (decode input)).val (fun block => (selected block).val) encode

private theorem raw_model (input : Bytes) :
    ((MD4HostProgram55.program (decode input)).bind MD4HostSelector55.hostSelection).map
      (fun result => (result.1, encode result.2)) = MD4HostComplete55.rawBytes input := rfl

theorem raw_result (input : Bytes) : (raw input).result = MD4HostComplete55.rawBytes input :=
  (MD4MeasuredAttempt55.raw_result _ _ encode (MD4HostProgram55.program (decode input))
    MD4HostSelector55.hostSelection (prepared (decode input)).property.1
    (fun block => (selected block).property.1)).trans (raw_model input)

theorem raw_work (input : Bytes) : (raw input).work ≤ 4440 + (73 + 135 * (2 ^ 19 - 1)) :=
  MD4MeasuredAttempt55.raw_work _ _ encode 4440 (73 + 135 * (2 ^ 19 - 1))
    (prepared (decode input)).property.2 (fun block => (selected block).property.2)

def attempt (input : Bytes) : Report := MD4MeasuredAttempt55.verify (fun candidate => (checked candidate).val) (raw input)

theorem attempt_result (input : Bytes) : (attempt input).result = MD4HostComplete55.verifiedBytes input := by
  change (MD4MeasuredAttempt55.verify _ (raw input)).result = _
  rw [MD4MeasuredAttempt55.verify_result _ _ MD4HostComplete55.independentCheck
    (fun candidate => (checked candidate).property.1), raw_result]
  rfl

def attemptCap : Nat := 4440 + 2197 + 73 + 135 * (2 ^ 19 - 1)

theorem attempt_cap_value : attemptCap = 70785455 := by decide

theorem attempt_work (input : Bytes) : (attempt input).work ≤ attemptCap := by
  have verified := MD4MeasuredAttempt55.verify_work (fun candidate => (checked candidate).val)
    (raw input) 2197 (fun candidate => (checked candidate).property.2)
  have before := raw_work input
  change (attempt input).work ≤ (raw input).work + 2197 at verified
  unfold attemptCap
  omega

theorem reference_attempt_cap :
    MD4CompleteWork55.attemptCap (MD4CompleteWork55.selectionSchedulePrices 4440 2197) = attemptCap :=
  MD4CompleteWork55.selection_schedule_cap _ _

def complete (inputs : List Bytes) : Report := MD4FiniteWork55.complete attempt MD4HostRetry55.zeroBytes inputs

theorem complete_result (inputs : List Bytes) : (complete inputs).result = MD4HostComplete55.complete inputs :=
  (MD4FiniteWork55.complete_result attempt MD4HostComplete55.verifiedBytes attempt_result
    MD4HostRetry55.zeroBytes inputs).trans
      (MD4CompleteWork55.completed_eq_host MD4HostComplete55.verifiedBytes MD4HostRetry55.zeroBytes inputs)

theorem complete_work (inputs : List Bytes) : (complete inputs).work ≤ (inputs.length + 1) * attemptCap :=
  MD4FiniteWork55.complete_work attempt attemptCap attempt_work MD4HostRetry55.zeroBytes inputs

theorem complete_numeric_work (inputs : List Bytes) : (complete inputs).work ≤ (inputs.length + 1) * 70785455 := by
  simpa only [attempt_cap_value] using complete_work inputs

theorem reference_complete_work (inputs : List Bytes) :
    (MD4CompleteWork55.complete (MD4CompleteWork55.selectionSchedulePrices 4440 2197) inputs).work ≤
      (inputs.length + 1) * attemptCap := MD4CompleteWork55.complete_selection_schedule_bound _ _ _

theorem complete_fallback_work (inputs : List Bytes)
    (exhausted : (MD4FiniteWork55.scan attempt inputs 1).result = none) :
    (complete inputs).work = (inputs.map (fun input => (attempt input).work)).sum +
      (attempt MD4HostRetry55.zeroBytes).work :=
  MD4FiniteWork55.complete_fallback_work attempt MD4HostRetry55.zeroBytes inputs exhausted

theorem complete_correct_with_work (inputs : List Bytes) :
    ∃ ordinal candidate, (complete inputs).result = some (ordinal, candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ inputs.length + 1 ∧
      candidate.toList ≠ (partnerBytes candidate).toList ∧
      MD4.digest candidate.toList = MD4.digest (partnerBytes candidate).toList ∧
      (complete inputs).work ≤ (inputs.length + 1) * attemptCap := by
  obtain ⟨ordinal, candidate, returned, positive, bounded, different, equal⟩ :=
    MD4HostComplete55.complete_counted_collision inputs
  exact ⟨ordinal, candidate, (complete_result inputs).trans returned, positive, bounded, different, equal,
    complete_work inputs⟩

def failure (inputs : List Bytes) : Prop :=
  (complete inputs).result = none ∨ ∃ ordinal candidate, (complete inputs).result = some (ordinal, candidate) ∧
    (candidate.toList = (partnerBytes candidate).toList ∨
      MD4.digest candidate.toList ≠ MD4.digest (partnerBytes candidate).toList)

theorem failure_eq_host (inputs : List Bytes) : failure inputs = MD4HostComplete55.failure inputs := by
  simp only [failure, complete_result, MD4HostComplete55.failure]

theorem no_wrong_or_exhaustion (inputs : List Bytes) : ¬failure inputs := by
  rw [failure_eq_host]
  exact MD4HostComplete55.no_wrong_or_exhaustion inputs

theorem failure_event_empty {Choice : Type*} (inputs : Choice → List Bytes) :
    {choice | failure (inputs choice)} = ∅ := by
  ext choice
  simp only [Set.mem_ofPred_eq, no_wrong_or_exhaustion, Set.mem_empty_iff_false]

theorem failure_probability_zero {Choice : Type*} [MeasurableSpace Choice] (μ : Measure Choice)
    (inputs : Choice → List Bytes) : μ {choice | failure (inputs choice)} = 0 := by
  rw [failure_event_empty]
  exact measure_empty

theorem engineering_failure_bound {Choice : Type*} [MeasurableSpace Choice] (μ : Measure Choice)
    (inputs : Choice → List Bytes) : μ {choice | failure (inputs choice)} ≤ (1 : ENNReal) / 2^128 := by
  rw [failure_probability_zero]
  exact zero_le

end Cryptopals.MD4CompleteSchedule55
