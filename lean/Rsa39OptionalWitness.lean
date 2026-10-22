import Rsa39OptionalRelative
import Rsa39SourceWitnessStep

/-!
An adaptive Miller--Rabin witness slot may be absent. The optional selector
omits screened-out candidates and calls after an earlier rejected witness;
when a call is reached, the source's 256-draw byte loop has a relative
quarter passing bound under the stated strong-liar count.
-/

namespace Cryptopals.Rsa39OptionalWitness

open Cryptopals.Rsa39OptionalRelative
open Cryptopals.Rsa39CursorOutputLaw
open Cryptopals.Rsa39CursorOutput
open Cryptopals.Rsa39FirstAcceptedLabel
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39SourceRawLaw
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39SourceWitnessStep
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open MeasureTheory ProbabilityTheory

theorem stopped_optional_source_one_witness_pass_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Option Choice)
    (position modulus width H M : Choice → Nat)
    (current : Set Ω)
    (hRaw : ∀ index, 256^(width index) = H index * (2 * M index))
    (hMask : ∀ index,
      2^(Nat.size (modulus index - 3)) = 2 * M index)
    (hH : ∀ index, 0 < H index) (hM : ∀ index, 0 < M index)
    (hBound : ∀ index, modulus index - 3 ≤ 2 * M index)
    (hPositive : ∀ index, 0 < modulus index - 3)
    (hQuarter : ∀ index,
      4 * (passingSamples (modulus index)).card ≤ modulus index - 3)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      ({ω | selected ω = some index} ∩ current) ∩
        {ω | ∃ value,
          (sampleLoop (modulus index - 3) (width index)
            (fun byte => bytes byte ω) 256 (position index)).1 =
              some value ∧
          witnessPass (modulus index) (2 + value) = true}) ≤
      (1 : ℝ) / 4 * P.real current := by
  let chosen (index : Choice) :=
    rawSelectedOutputEvent (H index) (M index)
      (modulus index - 3) 256 (hM index)
      (selectedWitnessResidues (modulus index) (M index))
  let event (index : Choice) :
      Finset (Fin 256 → Fin (256^(width index))) :=
    Finset.univ.filter (fun table =>
      castRawTableEquiv (width index) (H index) (M index)
        (hRaw index) table ∈ chosen index)
  let bad (index : Choice) :
      Set (Finset.Ico (position index)
        (position index + 256 * width index) → Fin 256) :=
    {table | sourceRawTableEquiv (position index) (width index)
      table ∈ event index}
  have hBadMeas : ∀ index, MeasurableSet (bad index) := by
    intro index
    exact (Set.toFinite _).measurableSet
  have hUniformBad : ∀ index,
      (uniformOn (Set.univ : Set
        (Finset.Ico (position index)
          (position index + 256 * width index) → Fin 256))).real
          (bad index) ≤ (1 : ℝ) / 4 := by
    intro index
    have hEventSet :
        (event index : Set (Fin 256 → Fin (256^(width index)))) =
          {table | castRawTableEquiv (width index) (H index)
            (M index) (hRaw index) table ∈ chosen index} := by
      ext table
      simp [event]
    change (uniformOn (Set.univ : Set
      (Finset.Ico (position index)
        (position index + 256 * width index) → Fin 256))
      {table | sourceRawTableEquiv (position index) (width index)
        table ∈ event index}).toReal ≤ (1 : ℝ) / 4
    rw [uniform_source_raw_table_event
      (position index) (width index) (event index),
      hEventSet,
      uniform_equiv_event
        (castRawTableEquiv (width index) (H index) (M index)
          (hRaw index)) (chosen index)]
    exact uniform_one_witness_raw_quarter
      (modulus index) (H index) (M index)
      (hH index) (hM index) (hBound index)
      (hPositive index) (hQuarter index)
  have hRelative := stopped_optional_uniform_next_event_bound_on
    P bytes hIndependent hMeasurable hUniform
    selected position (fun index => 256 * width index)
    current bad ((1 : ℝ) / 4) (by norm_num)
    hPrefixCurrent hBadMeas hUniformBad
  have hEvent (index : Choice) :
      {ω | ∃ value,
        (sampleLoop (modulus index - 3) (width index)
          (fun byte => bytes byte ω) 256 (position index)).1 =
            some value ∧
        witnessPass (modulus index) (2 + value) = true} =
        nextBytes bytes (position index) (256 * width index) ⁻¹'
          bad index := by
    ext ω
    change (∃ value,
      (sampleLoop (modulus index - 3) (width index)
        (fun byte => bytes byte ω) 256 (position index)).1 =
          some value ∧
        witnessPass (modulus index) (2 + value) = true) ↔
      sourceRawTableEquiv (position index) (width index)
        (nextBytes bytes (position index)
          (256 * width index) ω) ∈ event index
    constructor
    · intro hPass
      have hSelected := (sampleLoop_pass_iff_selected_table
        (modulus index) (width index) (H index) (M index)
        (position index) (fun byte => bytes byte ω)
        (hM index) (hRaw index) (hMask index)).mp hPass
      apply Finset.mem_filter.mpr
      exact ⟨Finset.mem_univ _, hSelected⟩
    · intro hMember
      have hSelected := (Finset.mem_filter.mp hMember).2
      exact (sampleLoop_pass_iff_selected_table
        (modulus index) (width index) (H index) (M index)
        (position index) (fun byte => bytes byte ω)
        (hM index) (hRaw index) (hMask index)).mpr hSelected
  simp_rw [hEvent]
  exact hRelative

/-- Source prime-phase success for optional, adaptively selected calls. -/
theorem stopped_optional_source_witness_step_success_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Option Choice)
    (position word trial passed : Choice → Nat)
    (current : Set Ω)
    (hQuarter : ∀ index,
      4 * (passingSamples (candidateWord (word index))).card ≤
        candidateWord (word index) - 3)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      ({ω | selected ω = some index} ∩ current) ∩
        {ω | primePhaseStep witnessPass
          (.witness (trial index) (word index) (passed index))
          (sampleLoop (candidateWord (word index) - 3) 128
            (fun byte => bytes byte ω) 256 (position index)).1 =
            (if passed index + 1 = 80 then .found (word index)
             else .witness (trial index) (word index)
               (passed index + 1))}) ≤
      (1 : ℝ) / 4 * P.real current := by
  let H : Choice → Nat := fun index =>
    (sourceWitnessHM (word index)).1
  let M : Choice → Nat := fun index =>
    (sourceWitnessHM (word index)).2
  have hParameters (index : Choice) := sourceWitnessHM_valid (word index)
  have hEvent (index : Choice) :
      {ω | primePhaseStep witnessPass
        (.witness (trial index) (word index) (passed index))
        (sampleLoop (candidateWord (word index) - 3) 128
          (fun byte => bytes byte ω) 256 (position index)).1 =
          (if passed index + 1 = 80 then .found (word index)
           else .witness (trial index) (word index)
             (passed index + 1))} =
      {ω | ∃ value,
        (sampleLoop (candidateWord (word index) - 3) 128
          (fun byte => bytes byte ω) 256 (position index)).1 = some value ∧
        witnessPass (candidateWord (word index)) (2 + value) = true} := by
    ext ω
    exact witness_step_success_iff (trial index) (word index)
      (passed index) (position index) (fun byte => bytes byte ω)
  simp_rw [hEvent]
  exact stopped_optional_source_one_witness_pass_probability_on
    P bytes hIndependent hMeasurable hUniform selected position
    (fun index => candidateWord (word index)) (fun _ => 128)
    H M current
    (fun index => (hParameters index).1)
    (fun index => (hParameters index).2.1)
    (fun index => (hParameters index).2.2.1)
    (fun index => (hParameters index).2.2.2.1)
    (fun index => (hParameters index).2.2.2.2.1)
    (fun index => (hParameters index).2.2.2.2.2)
    hQuarter hPrefixCurrent

end Cryptopals.Rsa39OptionalWitness
