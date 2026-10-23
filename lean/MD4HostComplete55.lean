import MD4HostProgram55
import MD4HostRetry55
import Mathlib.MeasureTheory.Measure.MeasureSpaceDef

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! The independent byte/path/full-digest verifier and one-based outer
controller, after the actual host-guard and reset-selector refinement.
No probabilistic claim about related Naito trials is needed: the same
algorithm on the all-zero input supplies finite deterministic completion. -/
namespace Cryptopals.MD4HostComplete55

open MD4SourceByteBridge55 MeasureTheory

abbrev Bytes := MD4SourceByteBridge55.Bytes

private theorem bind_equal_known {α β : Type} (source : Option α) (value : α) (f g : α → Option β)
    (returned : source=some value) (same : f value=g value) : source.bind f=source.bind g := by
  rw [returned]
  exact same

private theorem filtered_bind_eq {α : Type} (source : Option α) (check : α → Bool)
    (good : ∀ value,source=some value → check value=true) :
    source.bind (fun value => if check value then some value else none)=source := by
  cases returned : source with
  | none => rfl
  | some value => simp only [Option.bind_some,good value returned,ite_true]

theorem raw_word_attempt_eq_model (initial : MD4HostProgram55.Block) :
    MD4HostProgram55.rawAttempt initial=MD4WangTotalSearch55.attempt initial := by
  obtain ⟨prepared,returned,_,_⟩ := MD4ExecutableSource55.source_program_succeeds_with_path_and_shields initial
  exact (MD4HostProgram55.raw_attempt_eq_selected initial).trans
    (bind_equal_known _ prepared MD4NaitoSearch55.selectCandidate MD4NaitoSearch55.checkedSelection returned
      (MD4WangExecutableSuccess55.source_program_checked_eq_selected initial prepared returned).symm)

def rawBytes (input : Bytes) : Option (Nat×Bytes) :=
  (MD4HostProgram55.rawAttempt (decode input)).map fun result => (result.1,encode result.2)

theorem raw_bytes_eq_model (input : Bytes) : rawBytes input=attemptBytes input := by
  simp only [rawBytes,attemptBytes,raw_word_attempt_eq_model]

def independentCheck (candidate : Bytes) : Bool :=
  MD4Path55.allConditions.all (MD4Path55.holds (decode candidate)) &&
    decide (candidate.toList≠(partnerBytes candidate).toList ∧
      MD4.digest candidate.toList=MD4.digest (partnerBytes candidate).toList)

def verifiedBytes (input : Bytes) : Option (Nat×Bytes) :=
  (rawBytes input).bind fun result => if independentCheck result.2 then some result else none

theorem computed_candidate_passes_independent_check (input candidate : Bytes) (index : Nat)
    (returned : rawBytes input=some (index,candidate)) : independentCheck candidate=true := by
  rw [raw_bytes_eq_model] at returned
  have path := (attempt_bytes_sound input candidate index returned).1
  have collision := attempt_bytes_collision input candidate index returned
  simp only [independentCheck,path,decide_eq_true collision,Bool.and_self]

theorem verified_bytes_eq_model (input : Bytes) : verifiedBytes input=attemptBytes input := by
  have filtered := filtered_bind_eq (rawBytes input) (fun result => independentCheck result.2)
    (fun result returned => computed_candidate_passes_independent_check input result.2 result.1 returned)
  exact filtered.trans (raw_bytes_eq_model input)

def complete (inputs : List Bytes) : Option (Nat×Bytes) :=
  match MD4HostRetry55.countedSearchWith verifiedBytes inputs 1 with
  | some result => some result
  | none => (verifiedBytes MD4HostRetry55.zeroBytes).map fun result => (inputs.length+1,result.2)

theorem complete_eq_model (inputs : List Bytes) : complete inputs=MD4HostRetry55.completeCounted inputs := by
  have same : verifiedBytes=attemptBytes := funext verified_bytes_eq_model
  simp only [complete,same,MD4HostRetry55.completeCounted,MD4HostRetry55.countedSearch]
  rfl

theorem complete_counted_collision (inputs : List Bytes) :
    ∃ ordinal candidate,complete inputs=some (ordinal,candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ inputs.length+1 ∧
      candidate.toList≠(partnerBytes candidate).toList ∧
      MD4.digest candidate.toList=MD4.digest (partnerBytes candidate).toList := by
  rw [complete_eq_model]
  exact MD4HostRetry55.complete_counted_collision inputs

theorem native_count_fits_int64 (inputs : List Bytes) (nativeBudget : inputs.length ≤ 2147483647) :
    ∃ ordinal candidate,complete inputs=some (ordinal,candidate) ∧
      1 ≤ ordinal ∧ ordinal ≤ 2147483648 ∧ ordinal ≤ 9223372036854775807 := by
  obtain ⟨ordinal,candidate,returned,positive,under,_,_⟩ := complete_counted_collision inputs
  exact ⟨ordinal,candidate,returned,positive,by omega,by omega⟩

def failure (inputs : List Bytes) : Prop :=
  complete inputs=none ∨ ∃ ordinal candidate,complete inputs=some (ordinal,candidate) ∧
    (candidate.toList=(partnerBytes candidate).toList ∨
      MD4.digest candidate.toList≠MD4.digest (partnerBytes candidate).toList)

theorem no_wrong_or_exhaustion (inputs : List Bytes) : ¬failure inputs := by
  obtain ⟨ordinal,candidate,returned,_,_,different,sameDigest⟩ := complete_counted_collision inputs
  rw [failure,returned]
  simp only [Option.some_ne_none,false_or,Option.some.injEq,Prod.mk.injEq]
  rintro ⟨otherOrdinal,otherCandidate,⟨_,equal⟩,wrong⟩
  subst otherCandidate
  exact wrong.elim different (fun differentDigest => differentDigest sameDigest)

theorem failure_event_empty {Choice : Type*} (inputs : Choice → List Bytes) : {choice | failure (inputs choice)}=∅ := by
  ext choice
  simp only [Set.mem_ofPred_eq,no_wrong_or_exhaustion,Set.mem_empty_iff_false]

theorem failure_probability_zero {Choice : Type*} [MeasurableSpace Choice] (μ : Measure Choice)
    (inputs : Choice → List Bytes) : μ {choice | failure (inputs choice)}=0 := by
  rw [failure_event_empty]
  exact measure_empty

theorem engineering_failure_bound {Choice : Type*} [MeasurableSpace Choice] (μ : Measure Choice)
    (inputs : Choice → List Bytes) : μ {choice | failure (inputs choice)}≤(1:ENNReal)/2^128 := by
  rw [failure_probability_zero]
  exact zero_le

end Cryptopals.MD4HostComplete55
