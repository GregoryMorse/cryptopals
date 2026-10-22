import Rsa39CandidateOutput
import Rsa39OptionalRelative

/-!
Finite-table probability transfer for an arbitrary accepted-output subset.
Parameters remain abstract inside the proof to avoid unfolding enormous
concrete RSA finite spaces in kernel equality checks.
-/

namespace Cryptopals.Rsa39SelectedOutputLaw

open Cryptopals.Rsa39CandidateOutput
open Cryptopals.Rsa39CursorOutputLaw
open Cryptopals.Rsa39FirstAcceptedLabel
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39SourceRawLaw
open Cryptopals.Rsa39FreshOffset
open Cryptopals.Rsa39OptionalRelative
open MeasureTheory ProbabilityTheory

def SelectedOutput (bound width M : Nat) (selected : Finset (Fin (2 * M)))
    (bytes : Nat → Fin 256) (offset : Nat) : Prop :=
  ∃ residue ∈ selected,
    (sampleLoop bound width bytes 256 offset).1 = some residue.val

def rawEvent (bound width H M : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M)
    (selected : Finset (Fin (2 * M))) : Finset (Fin 256 → Fin (256^width)) :=
  Finset.univ.filter (fun table =>
    castRawTableEquiv width H M hRaw table ∈
      rawSelectedOutputEvent H M bound 256 hM selected)

theorem selectedOutput_iff_raw
    (bound width H M offset : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M)
    (hMask : 2^(Nat.size bound) = 2 * M)
    (selected : Finset (Fin (2 * M))) (bytes : Nat → Fin 256) :
    SelectedOutput bound width M selected bytes offset ↔
      sourceRawTableEquiv offset width (fun index => bytes index.val) ∈
        rawEvent bound width H M hRaw hM selected := by
  simp only [SelectedOutput, rawEvent, Finset.mem_filter, Finset.mem_univ, true_and]
  exact sampleLoop_selected_iff bound width H M offset bytes hM hRaw hMask selected

theorem selectedOutput_measurable
    {Ω : Type*} [MeasurableSpace Ω]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (bound width H M offset : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M)
    (hMask : 2^(Nat.size bound) = 2 * M)
    (selected : Finset (Fin (2 * M))) :
    MeasurableSet {ω | SelectedOutput bound width M selected
      (fun index => bytes index ω) offset} := by
  let bad : Set (Finset.Ico offset (offset + 256 * width) → Fin 256) :=
    {table | sourceRawTableEquiv offset width table ∈ rawEvent bound width H M hRaw hM selected}
  have hEvent : {ω | SelectedOutput bound width M selected (fun index => bytes index ω) offset} =
      nextBytes bytes offset (256 * width) ⁻¹' bad := by
    ext ω
    exact selectedOutput_iff_raw bound width H M offset hRaw hM hMask selected _
  rw [hEvent]
  have hFuture : Measurable (nextBytes bytes offset (256 * width)) := by
    apply measurable_pi_iff.mpr
    intro index; exact hMeasurable index.val
  exact (Set.toFinite bad).measurableSet.preimage hFuture

theorem fixed_selectedOutput_probability
    {Ω : Type*} [MeasurableSpace Ω]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (bound width H M offset numerator denominator : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M) (hH : 0 < H)
    (hMask : 2^(Nat.size bound) = 2 * M)
    (hBound : bound ≤ 2 * M) (hPositive : 0 < bound) (hDenominator : 0 < denominator)
    (selected : Finset (Fin (2 * M)))
    (hSelected : ∀ residue ∈ selected, residue.val < bound)
    (hRatio : denominator * selected.card ≤ numerator * bound) :
    P.real {ω | SelectedOutput bound width M selected (fun index => bytes index ω) offset} ≤
      (numerator : ℝ) / denominator := by
  let event := rawEvent bound width H M hRaw hM selected
  have hEvent : {ω | SelectedOutput bound width M selected (fun index => bytes index ω) offset} =
      {ω | sourceRawTableEquiv offset width (nextBytes bytes offset (256 * width) ω) ∈ event} := by
    ext ω
    exact selectedOutput_iff_raw bound width H M offset hRaw hM hMask selected _
  rw [hEvent, measureReal_def,
    fixed_source_raw_table_event P bytes hIndependent hUniform offset width event]
  have hEventSet : (event : Set (Fin 256 → Fin (256^width))) =
      {table | castRawTableEquiv width H M hRaw table ∈
        rawSelectedOutputEvent H M bound 256 hM selected} := by
    ext table; simp [event, rawEvent]
  rw [hEventSet, uniform_equiv_event (castRawTableEquiv width H M hRaw)]
  exact uniform_raw_selected_fraction H M bound 256 numerator denominator
    hH hM hDenominator hBound hPositive selected hSelected hRatio

theorem stopped_optional_selectedOutput_probability_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (bound width H M numerator denominator : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M) (hH : 0 < H)
    (hMask : 2^(Nat.size bound) = 2 * M)
    (hBound : bound ≤ 2 * M) (hPositive : 0 < bound) (hDenominator : 0 < denominator)
    (residues : Finset (Fin (2 * M)))
    (hResidues : ∀ residue ∈ residues, residue.val < bound)
    (hRatio : denominator * residues.card ≤ numerator * bound)
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hPrefixCurrent : ∀ index,
      ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
        MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
          pastBytes bytes (position index) ⁻¹' pastEvent) :
    P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | SelectedOutput bound width M residues (fun byte => bytes byte ω) (position index)}) ≤
        (numerator : ℝ) / denominator * P.real current := by
  let bad (index : Choice) :
      Set (Finset.Ico (position index) (position index + 256 * width) → Fin 256) :=
    {table | sourceRawTableEquiv (position index) width table ∈
      rawEvent bound width H M hRaw hM residues}
  have hEvent (index : Choice) :
      {ω | SelectedOutput bound width M residues (fun byte => bytes byte ω) (position index)} =
        nextBytes bytes (position index) (256 * width) ⁻¹' bad index := by
    ext ω
    exact selectedOutput_iff_raw bound width H M (position index) hRaw hM hMask residues _
  have hBoundEvent (index : Choice) :
      P.real (nextBytes bytes (position index) (256 * width) ⁻¹' bad index) ≤
        (numerator : ℝ) / denominator := by
    rw [← hEvent index]
    exact fixed_selectedOutput_probability P bytes hIndependent hUniform
      bound width H M (position index) numerator denominator hRaw hM hH hMask
      hBound hPositive hDenominator residues hResidues hRatio
  have hRelative := stopped_optional_next_event_bound_on P bytes
    hIndependent hMeasurable selected position (fun _ => 256 * width)
    current bad ((numerator : ℝ) / denominator) (by positivity) hPrefixCurrent
    (fun _ => (Set.toFinite _).measurableSet) hBoundEvent
  simpa only [hEvent] using hRelative

end Cryptopals.Rsa39SelectedOutputLaw
