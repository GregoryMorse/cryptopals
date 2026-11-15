import MD4FiniteWork55
import MD4SearchWork55
import MD4HostComplete55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Complete source-shaped accounting in named API units. Generic report
algebra is proved without importing MD4. The thin adapter below instantiates
the actual selector, byte encoder, independent verifier and zero fallback.
Preparation/verification prices refer to whole calls, not CPU instructions. -/
namespace Cryptopals.MD4CompleteWork55

open MD4SourceByteBridge55
abbrev Bytes := MD4HostComplete55.Bytes
abbrev Block := MD4HostProgram55.Block
abbrev Prices := MD4FiniteWork55.Prices
abbrev Report := MD4FiniteWork55.Report Bytes

attribute [local irreducible] MD4SearchWork55.select MD4HostProgram55.program
  MD4NaitoSearch55.selectCandidate MD4HostSelector55.hostSelection
  MD4HostComplete55.independentCheck

def rawFrom (prices : Prices) (source : Option Block) : Report :=
  MD4FiniteWork55.rawFields (fun block => (MD4SearchWork55.select block).result)
    (fun block => (MD4SearchWork55.select block).trials)
    (fun block => (MD4SearchWork55.select block).edits) encode prices source

theorem raw_from_result (prices : Prices) (source : Option Block) :
    (rawFrom prices source).result =
      (source.bind MD4HostSelector55.hostSelection).map (fun result => (result.1, encode result.2)) :=
  MD4FiniteWork55.raw_fields_result
    (fun block => (MD4SearchWork55.select block).result) MD4HostSelector55.hostSelection
    (fun block => (MD4SearchWork55.select block).trials)
    (fun block => (MD4SearchWork55.select block).edits) encode
    (fun block => (MD4SearchWork55.select_result block).trans
      (MD4HostSelector55.host_selection_eq_model block).symm) prices source

def raw (prices : Prices) (input : Bytes) : Report :=
  rawFrom prices (MD4HostProgram55.program (decode input))

theorem raw_result (prices : Prices) (input : Bytes) :
    (raw prices input).result = MD4HostComplete55.rawBytes input :=
  raw_from_result prices (MD4HostProgram55.program (decode input))

def verify (prices : Prices) (report : Report) : Report :=
  MD4FiniteWork55.verify MD4HostComplete55.independentCheck prices report

def attempt (prices : Prices) (input : Bytes) : Report := verify prices (raw prices input)

theorem attempt_result (prices : Prices) (input : Bytes) :
    (attempt prices input).result = MD4HostComplete55.verifiedBytes input := by
  change (MD4FiniteWork55.verify _ prices (raw prices input)).result = _
  rw [MD4FiniteWork55.verify_result, raw_result]
  rfl

def attemptCap (prices : Prices) : Nat :=
  MD4FiniteWork55.attemptCap prices (2 ^ 19 - 1) 19

theorem raw_work (prices : Prices) (input : Bytes) :
    (raw prices input).work + prices.verification ≤ attemptCap prices :=
  MD4FiniteWork55.raw_fields_work
    (fun block => (MD4SearchWork55.select block).result)
    (fun block => (MD4SearchWork55.select block).trials)
    (fun block => (MD4SearchWork55.select block).edits) encode prices (2 ^ 19 - 1) 19
    MD4SearchWork55.select_trials MD4SearchWork55.select_edits
    (MD4HostProgram55.program (decode input))

theorem attempt_work (prices : Prices) (input : Bytes) :
    (attempt prices input).work ≤ attemptCap prices :=
  (MD4FiniteWork55.verify_work MD4HostComplete55.independentCheck prices (raw prices input)).trans
    (raw_work prices input)

def scan (prices : Prices) (inputs : List Bytes) (ordinal : Nat) : Report :=
  MD4FiniteWork55.scan (attempt prices) inputs ordinal

theorem counted_eq_host (select : Bytes → Option (Nat × Bytes))
    (inputs : List Bytes) (ordinal : Nat) :
    MD4FiniteWork55.counted select inputs ordinal =
      MD4HostRetry55.countedSearchWith select inputs ordinal := by
  induction inputs generalizing ordinal with
  | nil => rfl
  | cons input rest ih =>
      simp only [MD4FiniteWork55.counted, MD4HostRetry55.countedSearchWith]
      cases select input with
      | none => exact ih _
      | some result => rfl

theorem scan_result (prices : Prices) (inputs : List Bytes) (ordinal : Nat) :
    (scan prices inputs ordinal).result =
      MD4HostRetry55.countedSearchWith MD4HostComplete55.verifiedBytes inputs ordinal :=
  (MD4FiniteWork55.scan_result (attempt prices) MD4HostComplete55.verifiedBytes
    (attempt_result prices) inputs ordinal).trans (counted_eq_host _ inputs ordinal)

theorem scan_work (prices : Prices) (inputs : List Bytes) (ordinal : Nat) :
    (scan prices inputs ordinal).work ≤ inputs.length * attemptCap prices :=
  MD4FiniteWork55.scan_work (attempt prices) (attemptCap prices) (attempt_work prices) inputs ordinal

theorem scan_failure_work (prices : Prices) (inputs : List Bytes) (ordinal : Nat)
    (failed : (scan prices inputs ordinal).result = none) :
    (scan prices inputs ordinal).work = (inputs.map (fun input => (attempt prices input).work)).sum :=
  MD4FiniteWork55.scan_failure_work (attempt prices) inputs ordinal failed

def complete (prices : Prices) (inputs : List Bytes) : Report :=
  MD4FiniteWork55.complete (attempt prices) MD4HostRetry55.zeroBytes inputs

theorem completed_eq_host (select : Bytes → Option (Nat × Bytes)) (fallback : Bytes)
    (inputs : List Bytes) :
    MD4FiniteWork55.completed select fallback inputs =
      (match MD4HostRetry55.countedSearchWith select inputs 1 with
       | some result => some result
       | none => (select fallback).map (fun result => (inputs.length + 1, result.2))) := by
  unfold MD4FiniteWork55.completed
  rw [counted_eq_host]
  cases returned : MD4HostRetry55.countedSearchWith select inputs 1 <;> rfl

theorem complete_result (prices : Prices) (inputs : List Bytes) :
    (complete prices inputs).result = MD4HostComplete55.complete inputs :=
  (MD4FiniteWork55.complete_result (attempt prices) MD4HostComplete55.verifiedBytes
    (attempt_result prices) MD4HostRetry55.zeroBytes inputs).trans
      (completed_eq_host MD4HostComplete55.verifiedBytes MD4HostRetry55.zeroBytes inputs)

theorem complete_work (prices : Prices) (inputs : List Bytes) :
    (complete prices inputs).work ≤ (inputs.length + 1) * attemptCap prices :=
  MD4FiniteWork55.complete_work (attempt prices) (attemptCap prices) (attempt_work prices)
    MD4HostRetry55.zeroBytes inputs

theorem complete_fallback_work (prices : Prices) (inputs : List Bytes)
    (failed : (scan prices inputs 1).result = none) :
    (complete prices inputs).work =
      (inputs.map (fun input => (attempt prices input).work)).sum +
        (attempt prices MD4HostRetry55.zeroBytes).work :=
  MD4FiniteWork55.complete_fallback_work (attempt prices) MD4HostRetry55.zeroBytes inputs failed

theorem complete_correct (prices : Prices) (inputs : List Bytes) :
    ∃ ordinal candidate, (complete prices inputs).result = some (ordinal, candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ inputs.length + 1 ∧
      candidate.toList ≠ (partnerBytes candidate).toList ∧
      MD4.digest candidate.toList = MD4.digest (partnerBytes candidate).toList := by
  rw [complete_result]
  exact MD4HostComplete55.complete_counted_collision inputs

theorem complete_correct_with_work (prices : Prices) (inputs : List Bytes) :
    ∃ ordinal candidate, (complete prices inputs).result = some (ordinal, candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ inputs.length + 1 ∧
      candidate.toList ≠ (partnerBytes candidate).toList ∧
      MD4.digest candidate.toList = MD4.digest (partnerBytes candidate).toList ∧
      (complete prices inputs).work ≤ (inputs.length + 1) * attemptCap prices := by
  obtain ⟨ordinal, candidate, returned, positive, bounded, distinct, equal⟩ :=
    complete_correct prices inputs
  exact ⟨ordinal, candidate, returned, positive, bounded, distinct, equal,
    complete_work prices inputs⟩

/-- Mixed schedule units: preparation and verifier are explicit whole-call
prices; the selector uses its checked 43/73/1 forward/inverse-step schedule.
This does not assert a primitive instruction price for the other two calls. -/
def selectionSchedulePrices (preparation verification : Nat) : Prices :=
  ⟨preparation, 43, 73, 1, verification⟩

theorem selection_schedule_cap (preparation verification : Nat) :
    attemptCap (selectionSchedulePrices preparation verification) =
      preparation + verification + 73 + 135 * (2 ^ 19 - 1) := by
  simp only [attemptCap, selectionSchedulePrices, MD4FiniteWork55.attemptCap]
  omega

theorem complete_selection_schedule_bound (preparation verification : Nat) (inputs : List Bytes) :
    (complete (selectionSchedulePrices preparation verification) inputs).work ≤
      (inputs.length + 1) * (preparation + verification + 73 + 135 * (2 ^ 19 - 1)) := by
  rw [← selection_schedule_cap]
  exact complete_work _ inputs

end Cryptopals.MD4CompleteWork55
