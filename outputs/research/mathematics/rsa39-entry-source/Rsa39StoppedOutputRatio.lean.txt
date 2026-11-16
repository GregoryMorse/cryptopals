import Rsa39SelectedOutputRatio
import Rsa39OptionalRatio

/-!
The source sampler's exact accepted-output ratio survives adaptive cursors,
optional visits and conditioning on the actual past-byte source prefix.
-/

namespace Cryptopals.Rsa39StoppedOutputRatio

open Cryptopals.Rsa39SelectedOutputRatio
open Cryptopals.Rsa39SelectedOutputLaw
open Cryptopals.Rsa39OptionalRatio
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory

theorem stopped_selectedOutput_measurable
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (bytes : Nat → Ω → Fin 256) (hMeasurable : ∀ index, Measurable (bytes index))
    (bound width H M : Nat) (hRaw : 256^width = H * (2 * M)) (hM : 0 < M)
    (hMask : 2^(Nat.size bound) = 2 * M) (residues : Finset (Fin (2 * M)))
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hPrefix : ∀ index, ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent) :
    MeasurableSet (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | SelectedOutput bound width M residues (fun byte => bytes byte ω) (position index)}) := by
  let bad (index : Choice) :
      Set (Finset.Ico (position index) (position index + 256 * width) → Fin 256) :=
    {table | sourceRawTableEquiv (position index) width table ∈ rawEvent bound width H M hRaw hM residues}
  have hEvent (index : Choice) :
      {ω | SelectedOutput bound width M residues (fun byte => bytes byte ω) (position index)} =
        nextBytes bytes (position index) (256 * width) ⁻¹' bad index := by
    ext ω
    exact selectedOutput_iff_raw bound width H M (position index) hRaw hM hMask residues _
  simp only [hEvent]
  exact optional_next_event_measurable bytes hMeasurable selected position (fun _ => 256 * width)
    current bad hPrefix (fun _ => (Set.toFinite _).measurableSet)

theorem stopped_optional_selectedOutput_ratio_on
    {Ω Choice : Type*} [MeasurableSpace Ω] [Fintype Choice]
    (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hMeasurable : ∀ index, Measurable (bytes index))
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (bound width H M a b : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M) (hH : 0 < H)
    (hMask : 2^(Nat.size bound) = 2 * M) (hPositive : 0 < bound)
    (first second : Finset (Fin (2 * M)))
    (hFirst : ∀ residue ∈ first, residue.val < bound)
    (hSecond : ∀ residue ∈ second, residue.val < bound)
    (hRatio : b * first.card = a * second.card)
    (selected : Ω → Option Choice) (position : Choice → Nat) (current : Set Ω)
    (hPrefix : ∀ index, ∃ pastEvent : Set (Finset.range (position index) → Fin 256),
      MeasurableSet pastEvent ∧ ({ω | selected ω = some index} ∩ current) =
        pastBytes bytes (position index) ⁻¹' pastEvent) :
    (b : ℝ) * P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | SelectedOutput bound width M first (fun byte => bytes byte ω) (position index)}) =
    (a : ℝ) * P.real (⋃ index : Choice, ({ω | selected ω = some index} ∩ current) ∩
      {ω | SelectedOutput bound width M second (fun byte => bytes byte ω) (position index)}) := by
  let bad (residues : Finset (Fin (2 * M))) (index : Choice) :
      Set (Finset.Ico (position index) (position index + 256 * width) → Fin 256) :=
    {table | sourceRawTableEquiv (position index) width table ∈ rawEvent bound width H M hRaw hM residues}
  have hEvent (residues : Finset (Fin (2 * M))) (index : Choice) :
      {ω | SelectedOutput bound width M residues (fun byte => bytes byte ω) (position index)} =
        nextBytes bytes (position index) (256 * width) ⁻¹' bad residues index := by
    ext ω
    exact selectedOutput_iff_raw bound width H M (position index) hRaw hM hMask residues _
  have hFixed (index : Choice) := fixed_selectedOutput_ratio P bytes hIndependent hUniform
    bound width H M (position index) a b hRaw hM hH hMask hPositive first second hFirst hSecond hRatio
  have hRelative := stopped_optional_next_event_ratio_on P bytes hIndependent hMeasurable
    selected position (fun _ => 256 * width) current (bad first) (bad second) (a : ℝ) (b : ℝ)
    hPrefix (fun _ => (Set.toFinite _).measurableSet) (fun _ => (Set.toFinite _).measurableSet)
    (by intro index; simpa only [hEvent] using hFixed index)
  simpa only [hEvent] using hRelative

end Cryptopals.Rsa39StoppedOutputRatio
