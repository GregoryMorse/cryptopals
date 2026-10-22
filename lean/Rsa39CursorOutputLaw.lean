import Rsa39CursorOutput
import Rsa39SourceRawLaw
import Rsa39StoppedRelative

/-!
Fixed-cursor probability for the successful Miller–Rabin witness branch,
derived from IID uniform OS bytes through the exact big-endian source loop.
The adaptive candidate and later-witness cursor law is a separate theorem.
-/

namespace Cryptopals.Rsa39CursorOutputLaw

open Cryptopals.Rsa39CursorOutput
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39SourceRawLaw
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39FirstAcceptedLabel
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39StoppedRelative
open MeasureTheory ProbabilityTheory

def castRawTableEquiv (width H M : Nat)
    (hRaw : 256^width = H * (2 * M)) :
    (Fin 256 → Fin (256^width)) ≃
      (Fin 256 → Fin (H * (2 * M))) where
  toFun table attempt := Fin.cast hRaw (table attempt)
  invFun table attempt := Fin.cast hRaw.symm (table attempt)
  left_inv table := by
    funext attempt
    apply Fin.ext
    rfl
  right_inv table := by
    funext attempt
    apply Fin.ext
    rfl

theorem fixed_source_one_witness_pass_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (modulus width H M offset : Nat)
    (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size (modulus - 3)) = 2 * M)
    (hH : 0 < H) (hM : 0 < M)
    (hBound : modulus - 3 ≤ 2 * M)
    (hPositive : 0 < modulus - 3)
    (hQuarter : 4 * (passingSamples modulus).card ≤ modulus - 3) :
    P.real {ω | ∃ value,
      (sampleLoop (modulus - 3) width
        (fun index => bytes index ω) 256 offset).1 = some value ∧
          witnessPass modulus (2 + value) = true} ≤ (1 : ℝ) / 4 := by
  let chosen := rawSelectedOutputEvent H M (modulus - 3) 256 hM
    (selectedWitnessResidues modulus M)
  let castTable := castRawTableEquiv width H M hRaw
  let event : Finset (Fin 256 → Fin (256^width)) :=
    Finset.univ.filter (fun table => castTable table ∈ chosen)
  have hEvent :
      {ω | ∃ value,
        (sampleLoop (modulus - 3) width
          (fun index => bytes index ω) 256 offset).1 = some value ∧
            witnessPass modulus (2 + value) = true} =
      {ω | sourceRawTableEquiv offset width
        (nextBytes bytes offset (256 * width) ω) ∈ event} := by
    ext ω
    simp only [event, Finset.mem_filter,
      Finset.mem_univ, true_and]
    exact sampleLoop_pass_iff_selected_table modulus width H M
      offset (fun index => bytes index ω) hM hRaw hMask
  rw [hEvent, measureReal_def]
  rw [fixed_source_raw_table_event P bytes hIndependent hUniform
    offset width event]
  have hEventSet : (event : Set (Fin 256 → Fin (256^width))) =
      {table | castTable table ∈ chosen} := by
    ext table
    simp [event]
  rw [hEventSet,
    uniform_equiv_event castTable chosen]
  exact uniform_one_witness_raw_quarter
    modulus H M hH hM hBound hPositive hQuarter

/-- A witness call may use a modulus and cursor selected by earlier OS
bytes. Mixing over all such prefix-determined choices preserves the one-call
quarter bound, without charging for the number of possible choices. -/
theorem stopped_source_one_witness_pass_probability
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Choice)
    (position modulus width H M : Choice → Nat)
    (hRaw : ∀ index, 256^(width index) = H index * (2 * M index))
    (hMask : ∀ index,
      2^(Nat.size (modulus index - 3)) = 2 * M index)
    (hH : ∀ index, 0 < H index) (hM : ∀ index, 0 < M index)
    (hBound : ∀ index, modulus index - 3 ≤ 2 * M index)
    (hPositive : ∀ index, 0 < modulus index - 3)
    (hQuarter : ∀ index,
      4 * (passingSamples (modulus index)).card ≤ modulus index - 3)
    (hPrefix : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧
        {ω | selected ω = index} =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      {ω | selected ω = index} ∩
        {ω | ∃ value,
          (sampleLoop (modulus index - 3) (width index)
            (fun byte => bytes byte ω) 256 (position index)).1 =
              some value ∧
            witnessPass (modulus index) (2 + value) = true}) ≤
      (1 : ℝ) / 4 := by
  let chosen (index : Choice) :=
    rawSelectedOutputEvent (H index) (M index)
      (modulus index - 3) 256 (hM index)
      (selectedWitnessResidues (modulus index) (M index))
  let event (index : Choice) :
      Finset (Fin 256 → Fin (256^(width index))) :=
    Finset.univ.filter (fun table =>
      castRawTableEquiv (width index) (H index) (M index)
        (hRaw index) table ∈ chosen index)
  have hUniformBad : ∀ index,
      (uniformOn (Set.univ : Set
        (Fin 256 → Fin (256^(width index))))).real
          (event index : Set _) ≤ (1 : ℝ) / 4 := by
    intro index
    have hEventSet :
        (event index : Set (Fin 256 → Fin (256^(width index)))) =
          {table | castRawTableEquiv (width index) (H index)
            (M index) (hRaw index) table ∈ chosen index} := by
      ext table
      simp [event]
    rw [hEventSet, measureReal_def,
      uniform_equiv_event
        (castRawTableEquiv (width index) (H index) (M index)
          (hRaw index)) (chosen index)]
    exact uniform_one_witness_raw_quarter
      (modulus index) (H index) (M index)
      (hH index) (hM index) (hBound index)
      (hPositive index) (hQuarter index)
  have hTable := stopped_source_raw_table_event_bound
    P bytes hIndependent hMeasurable hUniform
    selected position width event ((1 : ℝ) / 4)
    hPrefix hUniformBad
  have hEvent (index : Choice) :
      {ω | ∃ value,
        (sampleLoop (modulus index - 3) (width index)
          (fun byte => bytes byte ω) 256 (position index)).1 =
            some value ∧
          witnessPass (modulus index) (2 + value) = true} =
        {ω | sourceRawTableEquiv (position index) (width index)
          (nextBytes bytes (position index)
            (256 * width index) ω) ∈ event index} := by
    ext ω
    simp only [event, Finset.mem_filter,
      Finset.mem_univ, true_and]
    exact sampleLoop_pass_iff_selected_table
      (modulus index) (width index) (H index) (M index)
      (position index) (fun byte => bytes byte ω)
      (hM index) (hRaw index) (hMask index)
  simp_rw [hEvent]
  exact hTable

/-- Relative form for a previously successful witness prefix. The caller
supplies the source controller's proof that the selected call *and* current
prefix are determined before this call's byte cursor. -/
theorem stopped_source_one_witness_pass_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256)
    (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index,
      HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (selected : Ω → Choice)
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
        ({ω | selected ω = index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice,
      ({ω | selected ω = index} ∩ current) ∩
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
  have hRelative := stopped_uniform_next_event_bound_on
    P bytes hIndependent hMeasurable hUniform
    selected position (fun index => 256 * width index)
    current bad ((1 : ℝ) / 4)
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

end Cryptopals.Rsa39CursorOutputLaw
