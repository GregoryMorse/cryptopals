import Rsa39ScheduledTrace

/-!
Potential bounded-sampler calls for the default 2048-bit RSA generator.
Each of 512 prime searches may test 2^17 candidates; each candidate can
sample one word and up to 80 Miller–Rabin witnesses. If a pair is found,
`FromPrimes` may also sample 80 recheck witnesses for each factor. These
potential calls are numbered without assuming that skipped calls execute.
-/

namespace Cryptopals.Rsa39SamplerCallSchedule

open Cryptopals.Rsa39ScheduledTrace
open Cryptopals.Rsa39FailureEvents
open MeasureTheory

def candidateCallCount : Nat := 256 * 2 * (2^17) * 81
def recheckCallCount : Nat := 256 * 2 * 80

theorem all_calls_fit : candidateCallCount + recheckCallCount < 2^34 := by
  norm_num [candidateCallCount, recheckCallCount]

/-- Even if every potential call uses all 256 attempts at the maximum
129-byte width, the default key generator consumes fewer than 2^48 OS
bytes. This finite bound supports indexing adaptive stopping offsets. -/
theorem all_call_bytes_fit :
    (candidateCallCount + recheckCallCount) * 256 * 129 < 2^48 := by
  norm_num [candidateCallCount, recheckCallCount]

abbrev CandidateCall := Fin 81
abbrev RecheckCall := Fin 80

def candidateCallIndex (round : RoundIndex) (side : SideIndex)
    (candidate : CandidateIndex) (call : CandidateCall) : Fin (2^34) :=
  ⟨((round.val * 2 + side.val) * 2^17 + candidate.val) * 81 +
      call.val, by
    have hr := round.isLt
    have hs := side.isLt
    have hc := candidate.isLt
    have hk := call.isLt
    omega⟩

def recheckCallIndex (round : RoundIndex) (side : SideIndex)
    (call : RecheckCall) : Fin (2^34) :=
  ⟨candidateCallCount + (round.val * 2 + side.val) * 80 +
      call.val, by
    have hr := round.isLt
    have hs := side.isLt
    have hk := call.isLt
    have hTotal := all_calls_fit
    dsimp [candidateCallCount, recheckCallCount] at hTotal ⊢
    omega⟩

theorem candidate_index_before_rechecks
    (round : RoundIndex) (side : SideIndex)
    (candidate : CandidateIndex) (call : CandidateCall) :
    (candidateCallIndex round side candidate call).val <
      candidateCallCount := by
  have hr := round.isLt
  have hs := side.isLt
  have hc := candidate.isLt
  have hk := call.isLt
  dsimp [candidateCallIndex, candidateCallCount]
  omega

theorem recheck_index_after_candidates
    (round : RoundIndex) (side : SideIndex) (call : RecheckCall) :
    candidateCallCount ≤ (recheckCallIndex round side call).val := by
  dsimp [recheckCallIndex]
  omega

theorem candidate_recheck_disjoint
    (round₁ round₂ : RoundIndex) (side₁ side₂ : SideIndex)
    (candidate : CandidateIndex)
    (first : CandidateCall) (second : RecheckCall) :
    candidateCallIndex round₁ side₁ candidate first ≠
      recheckCallIndex round₂ side₂ second := by
  intro h
  have hValue := congrArg Fin.val h
  have hBefore := candidate_index_before_rechecks
    round₁ side₁ candidate first
  have hAfter := recheck_index_after_candidates
    round₂ side₂ second
  omega

theorem candidate_index_injective
    (round₁ round₂ : RoundIndex) (side₁ side₂ : SideIndex)
    (candidate₁ candidate₂ : CandidateIndex)
    (call₁ call₂ : CandidateCall)
    (h : candidateCallIndex round₁ side₁ candidate₁ call₁ =
      candidateCallIndex round₂ side₂ candidate₂ call₂) :
    round₁ = round₂ ∧ side₁ = side₂ ∧
      candidate₁ = candidate₂ ∧ call₁ = call₂ := by
  have hValue := congrArg Fin.val h
  have hr₁ := round₁.isLt
  have hr₂ := round₂.isLt
  have hs₁ := side₁.isLt
  have hs₂ := side₂.isLt
  have hc₁ := candidate₁.isLt
  have hc₂ := candidate₂.isLt
  have hk₁ := call₁.isLt
  have hk₂ := call₂.isLt
  dsimp [candidateCallIndex] at hValue
  constructor
  · apply Fin.ext
    omega
  constructor
  · apply Fin.ext
    omega
  constructor
  · apply Fin.ext
    omega
  · apply Fin.ext
    omega

theorem recheck_index_injective
    (round₁ round₂ : RoundIndex) (side₁ side₂ : SideIndex)
    (call₁ call₂ : RecheckCall)
    (h : recheckCallIndex round₁ side₁ call₁ =
      recheckCallIndex round₂ side₂ call₂) :
    round₁ = round₂ ∧ side₁ = side₂ ∧ call₁ = call₂ := by
  have hValue := congrArg Fin.val h
  have hr₁ := round₁.isLt
  have hr₂ := round₂.isLt
  have hs₁ := side₁.isLt
  have hs₂ := side₂.isLt
  have hk₁ := call₁.isLt
  have hk₂ := call₂.isLt
  dsimp [recheckCallIndex, candidateCallCount] at hValue
  constructor
  · apply Fin.ext
    omega

  constructor
  · apply Fin.ext
    omega
  · apply Fin.ext
    omega

abbrev CandidatePosition :=
  RoundIndex × SideIndex × CandidateIndex × CandidateCall
abbrev RecheckPosition := RoundIndex × SideIndex × RecheckCall
abbrev CallSlot := CandidatePosition ⊕ RecheckPosition

def callIndex : CallSlot → Fin (2^34)
  | .inl position => candidateCallIndex position.1 position.2.1
      position.2.2.1 position.2.2.2
  | .inr position => recheckCallIndex position.1 position.2.1
      position.2.2

theorem callIndex_injective : Function.Injective callIndex := by
  intro first second h
  cases first with
  | inl first =>
      cases second with
      | inl second =>
          obtain ⟨r₁, s₁, c₁, k₁⟩ := first
          obtain ⟨r₂, s₂, c₂, k₂⟩ := second
          obtain ⟨rfl, rfl, rfl, rfl⟩ := candidate_index_injective
            r₁ r₂ s₁ s₂ c₁ c₂ k₁ k₂ h
          rfl
      | inr second =>
          obtain ⟨r₁, s₁, c₁, k₁⟩ := first
          obtain ⟨r₂, s₂, k₂⟩ := second
          exact False.elim (candidate_recheck_disjoint
            r₁ r₂ s₁ s₂ c₁ k₁ k₂ h)
  | inr first =>
      cases second with
      | inl second =>
          obtain ⟨r₁, s₁, k₁⟩ := first
          obtain ⟨r₂, s₂, c₂, k₂⟩ := second
          exact False.elim (candidate_recheck_disjoint
            r₂ r₁ s₂ s₁ c₂ k₂ k₁ h.symm)
      | inr second =>
          obtain ⟨r₁, s₁, k₁⟩ := first
          obtain ⟨r₂, s₂, k₂⟩ := second
          obtain ⟨rfl, rfl, rfl⟩ := recheck_index_injective
            r₁ r₂ s₁ s₂ k₁ k₂ h
          rfl

def faultAt {Ω : Type*}
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop) (slot : CallSlot) (ω : Ω) : Prop :=
  match slot with
  | .inl position => candidateFault ω position.1 position.2.1
      position.2.2.1 position.2.2.2
  | .inr position => recheckFault ω position.1 position.2.1
      position.2.2

def indexedFault {Ω : Type*}
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop) (index : Fin (2^34)) : Set Ω :=
  {ω | ∃ slot : CallSlot,
    callIndex slot = index ∧ faultAt candidateFault recheckFault slot ω}

theorem indexed_fault_cell_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop)
    (hCandidate : ∀ round side candidate call,
      P.real {ω | candidateFault ω round side candidate call} ≤
        (1 : ℝ) / 2^256)
    (hRecheck : ∀ round side call,
      P.real {ω | recheckFault ω round side call} ≤
        (1 : ℝ) / 2^256)
    (index : Fin (2^34)) :
    P.real (indexedFault candidateFault recheckFault index) ≤
      (1 : ℝ) / 2^256 := by
  have hSlot : ∀ slot : CallSlot,
      P.real {ω | faultAt candidateFault recheckFault slot ω} ≤
        (1 : ℝ) / 2^256 := by
    intro slot
    cases slot with
    | inl position =>
        exact hCandidate position.1 position.2.1
          position.2.2.1 position.2.2.2
    | inr position =>
        exact hRecheck position.1 position.2.1 position.2.2
  have h := injective_index_cell_bound P callIndex callIndex_injective
    (fun slot : CallSlot =>
      {ω | faultAt candidateFault recheckFault slot ω})
    ((1 : ℝ) / 2^256) (by positivity) hSlot index
  simpa only [indexedFault, Set.mem_ofPred_eq] using h

theorem candidate_abort_covered
    {Ω : Type*} (table : Ω → TrialTable (2^17))
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop)
    (hCause : ∀ ω round side candidate,
      table ω round side candidate = none →
        ∃ call, candidateFault ω round side candidate call) :
    ∀ ω round side candidate,
      table ω round side candidate = none →
        ω ∈ ⋃ index, indexedFault candidateFault recheckFault index := by
  intro ω round side candidate hNone
  obtain ⟨call, hFault⟩ := hCause ω round side candidate hNone
  exact Set.mem_iUnion.mpr
    ⟨candidateCallIndex round side candidate call,
      Sum.inl ⟨round, side, candidate, call⟩, rfl, hFault⟩

theorem recheck_abort_covered
    {Ω : Type*} (recheckAbort : Set Ω)
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop)
    (hCause : ∀ ω ∈ recheckAbort,
      ∃ round side call, recheckFault ω round side call) :
    recheckAbort ⊆ ⋃ index,
      indexedFault candidateFault recheckFault index := by
  intro ω hAbort
  obtain ⟨round, side, call, hFault⟩ := hCause ω hAbort
  exact Set.mem_iUnion.mpr
    ⟨recheckCallIndex round side call,
      Sum.inr ⟨round, side, call⟩, rfl, hFault⟩

/-- The full finite-call budget includes bounded-sampler aborts in both the
prime-search loop and `FromPrimes` rechecks. A host refinement must supply the
fault attribution and the per-call laws; no candidate is assigned the
single-call 2^-256 probability. -/
theorem scheduled_failure_from_calls
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (recheckAbort : Set Ω)
    (candidateFault : Ω → RoundIndex → SideIndex →
      CandidateIndex → CandidateCall → Prop)
    (recheckFault : Ω → RoundIndex → SideIndex →
      RecheckCall → Prop)
    (hCandidateCause : ∀ ω round side candidate,
      table ω round side candidate = none →
        ∃ call, candidateFault ω round side candidate call)
    (hRecheckCause : ∀ ω ∈ recheckAbort,
      ∃ round side call, recheckFault ω round side call)
    (hMrSlot : ∀ round side candidate,
      P.real {ω | disagreeAt (table ω) round side candidate} ≤
        (1 : ℝ) / 2^160)
    (hPrimeSlot : ∀ round side,
      P.real {ω | exhaustedAt (table ω) round side} ≤
        (1 : ℝ) / 2^192)
    (hCandidateCall : ∀ round side candidate call,
      P.real {ω | candidateFault ω round side candidate call} ≤
        (1 : ℝ) / 2^256)
    (hRecheckCall : ∀ round side call,
      P.real {ω | recheckFault ω round side call} ≤
        (1 : ℝ) / 2^256)
    (hPair : P.real
      {ω | CleanPairExhaustion (scheduledRounds (table ω))} ≤
        (1 : ℝ) / 2^160) :
    P.real ({ω | TotalFailure (scheduledRounds (table ω))} ∪
      recheckAbort) < (1 : ℝ) / 2^128 := by
  exact scheduled_failure_bound P table
    (indexedFault candidateFault recheckFault)
    (candidate_abort_covered table candidateFault recheckFault
      hCandidateCause)
    recheckAbort
    (recheck_abort_covered recheckAbort candidateFault recheckFault
      hRecheckCause)
    hMrSlot hPrimeSlot
    (indexed_fault_cell_bound P candidateFault recheckFault
      hCandidateCall hRecheckCall) hPair
end Cryptopals.Rsa39SamplerCallSchedule
