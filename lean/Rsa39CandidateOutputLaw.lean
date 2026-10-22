import Rsa39SelectedOutputLaw

/-!
The source's actual 129-byte, 256-attempt candidate sampler. A successful
non-prime-core output has probability at most 799/800. Sampler exhaustion
is an escape from a clean rejection prefix and is budgeted separately.
-/

namespace Cryptopals.Rsa39CandidateOutputLaw

open Cryptopals.Rsa39CandidateOutput
open Cryptopals.Rsa39SelectedOutputLaw
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

def CandidateMiss (bytes : Nat → Fin 256) (offset : Nat) : Prop :=
  ∃ value, (sampleLoop (2^1024) 129 bytes 256 offset).1 = some value ∧
    coreOfWord value ∉ primeCores

def CandidateEscape (bytes : Nat → Fin 256) (offset : Nat) : Prop :=
  (sampleLoop (2^1024) 129 bytes 256 offset).1 = none ∨
    ∃ value, (sampleLoop (2^1024) 129 bytes 256 offset).1 = some value ∧
      coreOfWord value ∈ primeCores

theorem candidateEscape_iff_not_miss (bytes : Nat → Fin 256) (offset : Nat) :
    CandidateEscape bytes offset ↔ ¬CandidateMiss bytes offset := by
  classical
  unfold CandidateEscape CandidateMiss
  cases (sampleLoop (2^1024) 129 bytes 256 offset).1 <;> simp

theorem candidateMiss_iff_selected (bytes : Nat → Fin 256) (offset : Nat) :
    CandidateMiss bytes offset ↔
      SelectedOutput (2^1024) 129 (4 * 2^1022) nonPrimeResidues bytes offset := by
  constructor
  · rintro ⟨value, hSome, hMiss⟩
    have hRange := sampleLoop_some_lt (2^1024) 129 256 offset value bytes hSome
    have hWide : value < 2 * (4 * 2^1022) := by omega
    exact ⟨⟨value, hWide⟩, (nonPrimeResidues_iff _).mpr ⟨hRange, hMiss⟩, hSome⟩
  · rintro ⟨residue, hMember, hSome⟩
    exact ⟨residue.val, hSome, ((nonPrimeResidues_iff _).mp hMember).2⟩

theorem candidateMiss_event_eq_selected
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (offset : Nat) :
    {ω | CandidateMiss (fun index => bytes index ω) offset} =
      {ω | SelectedOutput (2^1024) 129 (4 * 2^1022) nonPrimeResidues
        (fun index => bytes index ω) offset} := by
  ext ω; exact candidateMiss_iff_selected (fun index => bytes index ω) offset

theorem candidateMiss_measurable
    {Ω : Type*} [MeasurableSpace Ω] (bytes : Nat → Ω → Fin 256)
    (hMeasurable : ∀ index, Measurable (bytes index)) (offset : Nat) :
    MeasurableSet {ω | CandidateMiss (fun index => bytes index ω) offset} := by
  rw [candidateMiss_event_eq_selected]
  exact selectedOutput_measurable bytes hMeasurable (2^1024) 129 128
    (4 * 2^1022) offset (by decide) (by positivity) (by decide) nonPrimeResidues

theorem fixed_candidate_miss_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound) (offset : Nat) :
    P.real {ω | CandidateMiss (fun index => bytes index ω) offset} ≤ (799 : ℝ) / 800 := by
  rw [candidateMiss_event_eq_selected]
  exact fixed_selectedOutput_probability P bytes hIndependent hUniform
    (2^1024) 129 128 (4 * 2^1022) offset 799 800 (by decide) (by positivity)
    (by decide) (by decide) (by omega) (by positivity) (by decide)
    nonPrimeResidues nonPrimeResidues_below (nonPrimeResidues_fraction hPrime)

theorem fixed_candidate_escape_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound) (offset : Nat) :
    (1 : ℝ) / 800 ≤ P.real {ω | CandidateEscape (fun index => bytes index ω) offset} := by
  have hComplement : {ω | CandidateEscape (fun index => bytes index ω) offset} =
      {ω | CandidateMiss (fun index => bytes index ω) offset}ᶜ := by
    ext ω; exact candidateEscape_iff_not_miss (fun index => bytes index ω) offset
  rw [hComplement, measureReal_compl (candidateMiss_measurable bytes hMeasurable offset)]
  have hUnit : P.real Set.univ = 1 := by simp [measureReal_def]
  rw [hUnit]
  linarith [fixed_candidate_miss_probability P bytes hIndependent hUniform hPrime offset]

/-- Adaptive offsets and skipped calls preserve the relative miss bound
when the conditioned event is determined before the selected call. -/
theorem stopped_optional_candidate_miss_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound)
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | CandidateMiss (fun byte => bytes byte ω) (position index)}) ≤
        (799 : ℝ) / 800 * P.real current := by
  simp only [candidateMiss_event_eq_selected]
  exact stopped_optional_selectedOutput_probability_on P bytes hIndependent
    hMeasurable hUniform (2^1024) 129 128 (4 * 2^1022) 799 800
    (by decide) (by positivity) (by decide) (by decide) (by omega)
    (by positivity) (by decide) nonPrimeResidues nonPrimeResidues_below
    (nonPrimeResidues_fraction hPrime) selected position current hPrefixCurrent

/-- If the next candidate call is reached throughout a clean prefix, its
prime-hit-or-abort escape mass is at least 1/800 of that prefix's mass. -/
theorem stopped_optional_candidate_escape_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (hPrime : PrimePopulationLowerBound)
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hReached : ∀ ω ∈ current, ∃ index, selected ω = some index)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    (1 : ℝ) / 800 * P.real current ≤
      P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
        {ω | CandidateEscape (fun byte => bytes byte ω) (position index)}) := by
  classical
  let miss : Set Ω := ⋃ index : Choice,
    ({ω | selected ω = some index} ∩ current) ∩
      {ω | CandidateMiss (fun byte => bytes byte ω) (position index)}
  let escape : Set Ω := ⋃ index : Choice,
    ({ω | selected ω = some index} ∩ current) ∩
      {ω | CandidateEscape (fun byte => bytes byte ω) (position index)}
  have hCover : current ⊆ miss ∪ escape := by
    intro ω hCurrent
    obtain ⟨index, hSelected⟩ := hReached ω hCurrent
    by_cases hMiss : CandidateMiss (fun byte => bytes byte ω) (position index)
    · exact Or.inl (Set.mem_iUnion.mpr ⟨index, ⟨hSelected, hCurrent⟩, hMiss⟩)
    · exact Or.inr (Set.mem_iUnion.mpr ⟨index, ⟨hSelected, hCurrent⟩,
        (candidateEscape_iff_not_miss _ _).mpr hMiss⟩)
  have hMass : P.real current ≤ P.real miss + P.real escape :=
    (measureReal_mono hCover).trans (measureReal_union_le _ _)
  have hMiss := stopped_optional_candidate_miss_probability_on P bytes hIndependent
    hMeasurable hUniform hPrime selected position current hPrefixCurrent
  change P.real miss ≤ (799 : ℝ) / 800 * P.real current at hMiss
  change (1 : ℝ) / 800 * P.real current ≤ P.real escape
  linarith

end Cryptopals.Rsa39CandidateOutputLaw
