import Rsa39EventBudget

/-!
The default Challenge 39 key generator has 256 pair rounds, two prime
searches per round, and at most 2^17 candidate trials per search. A latent
table represents potential trials even when the source exits early. This file
maps every observed Miller–Rabin disagreement to a numbered potential call.
The probability law of a table populated from consecutive OS bytes is a
separate obligation.
-/

namespace Cryptopals.Rsa39ScheduledTrace

open Cryptopals.Rsa39SourceLoops
open Cryptopals.Rsa39FailureEvents
open Cryptopals.Rsa39PrimeBands
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39EventBudget
open MeasureTheory

abbrev RoundIndex := Fin 256
abbrev SideIndex := Fin 2
abbrev CandidateIndex := Fin (2^17)
abbrev TrialTable (cap : Nat) := RoundIndex → SideIndex → Fin cap →
  Option (Core × Bool)

def scheduledRounds {cap : Nat} (table : TrialTable cap) : List KeyRound :=
  List.ofFn (fun round : RoundIndex =>
    (List.ofFn (fun candidate : Fin cap =>
      table round ⟨0, by decide⟩ candidate),
     List.ofFn (fun candidate : Fin cap =>
      table round ⟨1, by decide⟩ candidate)))

def disagreeAt {cap : Nat} (table : TrialTable cap) (round : RoundIndex)
    (side : SideIndex) (candidate : Fin cap) : Prop :=
  ∃ trial, table round side candidate = some trial ∧
    trial.2 ≠ primeGood trial.1

def slotIndex (round : RoundIndex) (side : SideIndex)
    (candidate : CandidateIndex) : Fin (2^27) :=
  ⟨(round.val * 2 + side.val) * 2^17 + candidate.val, by
    have hr := round.isLt
    have hs := side.isLt
    have hc := candidate.isLt
    omega⟩

theorem slotIndex_injective
    (round₁ round₂ : RoundIndex) (side₁ side₂ : SideIndex)
    (candidate₁ candidate₂ : CandidateIndex)
    (h : slotIndex round₁ side₁ candidate₁ =
      slotIndex round₂ side₂ candidate₂) :
    round₁ = round₂ ∧ side₁ = side₂ ∧ candidate₁ = candidate₂ := by
  have hValue := congrArg Fin.val h
  have hr₁ := round₁.isLt
  have hr₂ := round₂.isLt
  have hs₁ := side₁.isLt
  have hs₂ := side₂.isLt
  have hc₁ := candidate₁.isLt
  have hc₂ := candidate₂.isLt
  dsimp [slotIndex] at hValue
  constructor
  · apply Fin.ext
    omega
  constructor
  · apply Fin.ext
    omega
  · apply Fin.ext
    omega

/-- This is a deterministic coverage theorem. It does not assert an
independence or strong-liar probability for the source's random witnesses. -/
theorem misclassified_has_slot {cap : Nat} (table : TrialTable cap)
    (hBad : Misclassified (scheduledRounds table)) :
    ∃ round side candidate, disagreeAt table round side candidate := by
  obtain ⟨roundData, hRound, hSide⟩ := hBad
  obtain ⟨round, rfl⟩ := List.mem_ofFn.mp hRound
  rcases hSide with ⟨trial, hMember, hWrong⟩ |
      ⟨trial, hMember, hWrong⟩
  · change some trial ∈ List.ofFn (fun candidate : Fin cap =>
      table round ⟨0, by decide⟩ candidate) at hMember
    obtain ⟨candidate, hEq⟩ := List.mem_ofFn.mp hMember
    refine ⟨round, ⟨0, by decide⟩, candidate, trial, ?_, hWrong⟩
    exact hEq
  · change some trial ∈ List.ofFn (fun candidate : Fin cap =>
      table round ⟨1, by decide⟩ candidate) at hMember
    obtain ⟨candidate, hEq⟩ := List.mem_ofFn.mp hMember
    refine ⟨round, ⟨1, by decide⟩, candidate, trial, ?_, hWrong⟩
    exact hEq

def abortAt {cap : Nat} (table : TrialTable cap)
    (round : RoundIndex) (side : SideIndex) : Prop :=
  ∃ candidate, table round side candidate = none

def exhaustedAt {cap : Nat} (table : TrialTable cap)
    (round : RoundIndex) (side : SideIndex) : Prop :=
  ∀ candidate, ∃ trial,
    table round side candidate = some trial ∧ trial.1 ∉ primeCores

theorem clean_prime_failure_has_slot {cap : Nat} (table : TrialTable cap)
    (hFailure : CleanPrimeFailure (scheduledRounds table)) :
    ∃ round side, abortAt table round side ∨
      exhaustedAt table round side := by
  obtain ⟨roundData, hRound, hMode⟩ :=
    clean_prime_failure_modes (scheduledRounds table) hFailure
  obtain ⟨round, rfl⟩ := List.mem_ofFn.mp hRound
  rcases hMode with hAbort | hExhaust | hAbort | hExhaust
  · change none ∈ List.ofFn (fun candidate : Fin cap =>
      table round ⟨0, by decide⟩ candidate) at hAbort
    obtain ⟨candidate, hEq⟩ := List.mem_ofFn.mp hAbort
    exact ⟨round, ⟨0, by decide⟩, Or.inl ⟨candidate, hEq⟩⟩
  · refine ⟨round, ⟨0, by decide⟩, Or.inr ?_⟩
    unfold exhaustedAt
    intro candidate
    have hMember : table round ⟨0, by decide⟩ candidate ∈
        List.ofFn (fun c : Fin cap => table round ⟨0, by decide⟩ c) :=
      List.mem_ofFn.mpr ⟨candidate, rfl⟩
    exact hExhaust _ hMember
  · change none ∈ List.ofFn (fun candidate : Fin cap =>
      table round ⟨1, by decide⟩ candidate) at hAbort
    obtain ⟨candidate, hEq⟩ := List.mem_ofFn.mp hAbort
    exact ⟨round, ⟨1, by decide⟩, Or.inl ⟨candidate, hEq⟩⟩
  · refine ⟨round, ⟨1, by decide⟩, Or.inr ?_⟩
    unfold exhaustedAt
    intro candidate
    have hMember : table round ⟨1, by decide⟩ candidate ∈
        List.ofFn (fun c : Fin cap => table round ⟨1, by decide⟩ c) :=
      List.mem_ofFn.mpr ⟨candidate, rfl⟩
    exact hExhaust _ hMember

def primeIndex (round : RoundIndex) (side : SideIndex) : Fin 512 :=
  ⟨round.val * 2 + side.val, by
    have hr := round.isLt
    have hs := side.isLt
    omega⟩

theorem primeIndex_injective
    (round₁ round₂ : RoundIndex) (side₁ side₂ : SideIndex)
    (h : primeIndex round₁ side₁ = primeIndex round₂ side₂) :
    round₁ = round₂ ∧ side₁ = side₂ := by
  have hValue := congrArg Fin.val h
  have hr₁ := round₁.isLt
  have hr₂ := round₂.isLt
  have hs₁ := side₁.isLt
  have hs₂ := side₂.isLt
  dsimp [primeIndex] at hValue
  constructor <;> apply Fin.ext <;> omega

def samplerIndex (round : RoundIndex) (side : SideIndex)
    (candidate : CandidateIndex) : Fin (2^34) :=
  ⟨(slotIndex round side candidate).val, by
    have h := (slotIndex round side candidate).isLt
    omega⟩

theorem samplerIndex_injective
    (round₁ round₂ : RoundIndex) (side₁ side₂ : SideIndex)
    (candidate₁ candidate₂ : CandidateIndex)
    (h : samplerIndex round₁ side₁ candidate₁ =
      samplerIndex round₂ side₂ candidate₂) :
    round₁ = round₂ ∧ side₁ = side₂ ∧ candidate₁ = candidate₂ := by
  have hValue := congrArg Fin.val h
  have hSlot : slotIndex round₁ side₁ candidate₁ =
      slotIndex round₂ side₂ candidate₂ := Fin.ext hValue
  exact slotIndex_injective round₁ round₂ side₁ side₂
    candidate₁ candidate₂ hSlot

def primeBad {Ω : Type*} (table : Ω → TrialTable (2^17))
    (index : Fin 512) : Set Ω :=
  {ω | ∃ round side, primeIndex round side = index ∧
    exhaustedAt (table ω) round side}

def samplerBad {Ω : Type*} (table : Ω → TrialTable (2^17))
    (index : Fin (2^34)) : Set Ω :=
  {ω | ∃ round side candidate,
    samplerIndex round side candidate = index ∧
      table ω round side candidate = none}

theorem clean_prime_failure_covered {Ω : Type*}
    (table : Ω → TrialTable (2^17)) :
    {ω | CleanPrimeFailure (scheduledRounds (table ω))} ⊆
      (⋃ index, primeBad table index) ∪
        (⋃ index, samplerBad table index) := by
  intro ω hBad
  obtain ⟨round, side, hAbort | hExhaust⟩ :=
    clean_prime_failure_has_slot (table ω) hBad
  · obtain ⟨candidate, hNone⟩ := hAbort
    exact Or.inr (Set.mem_iUnion.mpr
      ⟨samplerIndex round side candidate,
        round, side, candidate, rfl, hNone⟩)
  · exact Or.inl (Set.mem_iUnion.mpr
      ⟨primeIndex round side, round, side, rfl, hExhaust⟩)

def mrBad {Ω : Type*} (table : Ω → TrialTable (2^17))
    (index : Fin (2^27)) : Set Ω :=
  {ω | ∃ round side candidate,
    slotIndex round side candidate = index ∧
      disagreeAt (table ω) round side candidate}

theorem misclassified_covered {Ω : Type*}
    (table : Ω → TrialTable (2^17)) :
    {ω | Misclassified (scheduledRounds (table ω))} ⊆
      ⋃ index, mrBad table index := by
  intro ω hBad
  obtain ⟨round, side, candidate, hSlot⟩ :=
    misclassified_has_slot (table ω) hBad
  exact Set.mem_iUnion.mpr
    ⟨slotIndex round side candidate, round, side, candidate, rfl, hSlot⟩

private theorem injective_index_cell_bound
    {Ω I J : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (encode : I → J) (hInjective : Function.Injective encode)
    (event : I → Set Ω) (cap : ℝ) (hCap : 0 ≤ cap)
    (hCell : ∀ i, P.real (event i) ≤ cap) (index : J) :
    P.real {ω | ∃ i, encode i = index ∧ ω ∈ event i} ≤ cap := by
  by_cases hExists : ∃ i, encode i = index
  · obtain ⟨chosen, hChosen⟩ := hExists
    have hEvent : {ω | ∃ i, encode i = index ∧ ω ∈ event i} =
        event chosen := by
      ext ω
      constructor
      · rintro ⟨i, hIndex, hMember⟩
        have hSame : i = chosen :=
          hInjective (hIndex.trans hChosen.symm)
        simpa [hSame] using hMember
      · intro hMember
        exact ⟨chosen, hChosen, hMember⟩
    rw [hEvent]
    exact hCell chosen
  · have hEmpty : {ω | ∃ i, encode i = index ∧ ω ∈ event i} = ∅ := by
      ext ω
      constructor
      · rintro ⟨i, hIndex, _⟩
        exact False.elim (hExists ⟨i, hIndex⟩)
      · intro hMember
        simp at hMember
    rw [hEmpty]
    simpa using hCap

theorem prime_cell_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (hSlot : ∀ round side,
      P.real {ω | exhaustedAt (table ω) round side} ≤
        (1 : ℝ) / 2^192)
    (index : Fin 512) :
    P.real (primeBad table index) ≤ (1 : ℝ) / 2^192 := by
  have hInjective : Function.Injective
      (fun position : RoundIndex × SideIndex =>
        primeIndex position.1 position.2) := by
    intro ⟨round₁, side₁⟩ ⟨round₂, side₂⟩ h
    obtain ⟨rfl, rfl⟩ := primeIndex_injective
      round₁ round₂ side₁ side₂ h
    rfl
  have h := injective_index_cell_bound P
    (fun position : RoundIndex × SideIndex =>
      primeIndex position.1 position.2)
    hInjective
    (fun position : RoundIndex × SideIndex =>
      {ω | exhaustedAt (table ω) position.1 position.2})
    ((1 : ℝ) / 2^192) (by positivity)
    (fun position => hSlot position.1 position.2) index
  simpa only [primeBad, Prod.exists, Set.mem_ofPred_eq] using h

theorem sampler_cell_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (hSlot : ∀ round side candidate,
      P.real {ω | table ω round side candidate = none} ≤
        (1 : ℝ) / 2^256)
    (index : Fin (2^34)) :
    P.real (samplerBad table index) ≤ (1 : ℝ) / 2^256 := by
  have hInjective : Function.Injective
      (fun position : RoundIndex × SideIndex × CandidateIndex =>
        samplerIndex position.1 position.2.1 position.2.2) := by
    intro ⟨round₁, side₁, candidate₁⟩
      ⟨round₂, side₂, candidate₂⟩ h
    obtain ⟨rfl, rfl, rfl⟩ := samplerIndex_injective
      round₁ round₂ side₁ side₂ candidate₁ candidate₂ h
    rfl
  have h := injective_index_cell_bound P
    (fun position : RoundIndex × SideIndex × CandidateIndex =>
      samplerIndex position.1 position.2.1 position.2.2)
    hInjective
    (fun position : RoundIndex × SideIndex × CandidateIndex =>
      {ω | table ω position.1 position.2.1 position.2.2 = none})
    ((1 : ℝ) / 2^256) (by positivity)
    (fun position => hSlot position.1 position.2.1 position.2.2) index
  simpa only [samplerBad, Prod.exists, Set.mem_ofPred_eq] using h

/-- A potential-call index names at most one source candidate slot. Thus its
failure probability is bounded by the per-candidate 80-witness law, with no
extra union factor hidden inside one index. -/
theorem mr_cell_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (hSlot : ∀ round side candidate,
      P.real {ω | disagreeAt (table ω) round side candidate} ≤
        (1 : ℝ) / 2^160)
    (index : Fin (2^27)) :
    P.real (mrBad table index) ≤ (1 : ℝ) / 2^160 := by
  by_cases hExists : ∃ round side candidate,
      slotIndex round side candidate = index
  · obtain ⟨round, side, candidate, hIndex⟩ := hExists
    have hEvent : mrBad table index =
        {ω | disagreeAt (table ω) round side candidate} := by
      ext ω
      change (∃ r s c, slotIndex r s c = index ∧
        disagreeAt (table ω) r s c) ↔
          disagreeAt (table ω) round side candidate
      constructor
      · rintro ⟨r, s, c, hOther, hBad⟩
        obtain ⟨hr, hs, hc⟩ := slotIndex_injective r round s side c candidate
          (hOther.trans hIndex.symm)
        subst r
        subst s
        subst c
        exact hBad
      · intro hBad
        exact ⟨round, side, candidate, hIndex, hBad⟩
    rw [hEvent]
    exact hSlot round side candidate
  · have hEmpty : mrBad table index = ∅ := by
      ext ω
      constructor
      · intro hBad
        obtain ⟨round, side, candidate, hIndex, _⟩ := hBad
        exact False.elim (hExists ⟨round, side, candidate, hIndex⟩)
      · intro hEmpty
        simp at hEmpty
    rw [hEmpty]
    norm_num

theorem scheduled_failure_bound
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (table : Ω → TrialTable (2^17))
    (hMrSlot : ∀ round side candidate,
      P.real {ω | disagreeAt (table ω) round side candidate} ≤
        (1 : ℝ) / 2^160)
    (hPrimeSlot : ∀ round side,
      P.real {ω | exhaustedAt (table ω) round side} ≤
        (1 : ℝ) / 2^192)
    (hSamplerSlot : ∀ round side candidate,
      P.real {ω | table ω round side candidate = none} ≤
        (1 : ℝ) / 2^256)
    (hPair : P.real
      {ω | CleanPairExhaustion (scheduledRounds (table ω))} ≤
        (1 : ℝ) / 2^160) :
    P.real {ω | TotalFailure (scheduledRounds (table ω))} <
      (1 : ℝ) / 2^128 := by
  exact indexed_failure_bound P
    (fun ω => scheduledRounds (table ω))
    (mrBad table) (primeBad table) (samplerBad table)
    (misclassified_covered table) (clean_prime_failure_covered table)
    (mr_cell_bound P table hMrSlot)
    (prime_cell_bound P table hPrimeSlot)
    (sampler_cell_bound P table hSamplerSlot) hPair

end Cryptopals.Rsa39ScheduledTrace
