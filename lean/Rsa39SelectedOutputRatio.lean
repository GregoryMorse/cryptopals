import Rsa39SelectedOutputLaw

/-!
Exact output-subset ratios for bounded source rejection sampling. Early
stopping and all-rejected tables affect every accepted residue by the same
factor. The result is an equality, needed for first-prime exchangeability.
-/

namespace Cryptopals.Rsa39SelectedOutputRatio

open Cryptopals.Rsa39SelectedOutputLaw
open Cryptopals.Rsa39FirstAcceptedLabel
open Cryptopals.Rsa39CursorOutputLaw
open Cryptopals.Rsa39ByteFoldEquiv
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39SourceRawLaw
open Cryptopals.Rsa39FreshOffset
open MeasureTheory ProbabilityTheory
open scoped ENNReal

theorem raw_selected_card_ratio
    (H M bound attempts a b : Nat) (hH : 0 < H) (hM : 0 < M) (hPositive : 0 < bound)
    (first second : Finset (Fin (2 * M)))
    (hFirst : ∀ residue ∈ first, residue.val < bound)
    (hSecond : ∀ residue ∈ second, residue.val < bound)
    (hRatio : b * first.card = a * second.card) :
    b * (rawSelectedOutputEvent H M bound attempts hM first).card =
      a * (rawSelectedOutputEvent H M bound attempts hM second).card := by
  rw [rawSelectedOutputEvent_card H M bound attempts hH hM hPositive first hFirst,
    rawSelectedOutputEvent_card H M bound attempts hH hM hPositive second hSecond]
  let count := (Cryptopals.Rsa39FirstPrimeLaw.outputEvent (rawGood H M bound) attempts
    (⟨0, by positivity⟩ : Fin (H * (2 * M)))).card
  change b * (H * first.card * count) = a * (H * second.card * count)
  calc
    b * (H * first.card * count) = (H * count) * (b * first.card) := by ring
    _ = (H * count) * (a * second.card) := by rw [hRatio]
    _ = a * (H * second.card * count) := by ring

theorem uniform_raw_selected_ratio
    (H M bound attempts a b : Nat) (hH : 0 < H) (hM : 0 < M) (hPositive : 0 < bound)
    (first second : Finset (Fin (2 * M)))
    (hFirst : ∀ residue ∈ first, residue.val < bound)
    (hSecond : ∀ residue ∈ second, residue.val < bound)
    (hRatio : b * first.card = a * second.card) :
    (b : ℝ) * (uniformOn (Set.univ : Set (Fin attempts → Fin (H * (2 * M))))).real
      (rawSelectedOutputEvent H M bound attempts hM first : Set _) =
    (a : ℝ) * (uniformOn (Set.univ : Set (Fin attempts → Fin (H * (2 * M))))).real
      (rawSelectedOutputEvent H M bound attempts hM second : Set _) := by
  let eventA := rawSelectedOutputEvent H M bound attempts hM first
  let eventB := rawSelectedOutputEvent H M bound attempts hM second
  have hMeasure (event : Finset (Fin attempts → Fin (H * (2 * M)))) :
      (uniformOn (Set.univ : Set (Fin attempts → Fin (H * (2 * M))))).real (event : Set _) =
        (event.card : ℝ) / Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
    have hUniform := uniformOn_apply_finset
      (s := (Finset.univ : Finset (Fin attempts → Fin (H * (2 * M))))) (t := event)
    simp only [Finset.univ_inter, Finset.card_univ] at hUniform
    have hEq : uniformOn (Set.univ : Set (Fin attempts → Fin (H * (2 * M))))
        (event : Set _) = (event.card : ENNReal) /
          Fintype.card (Fin attempts → Fin (H * (2 * M))) := by simpa using hUniform
    rw [measureReal_def, hEq]
    simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  rw [hMeasure eventA, hMeasure eventB]
  have hCount : (b : ℝ) * eventA.card = (a : ℝ) * eventB.card := by
    exact_mod_cast raw_selected_card_ratio H M bound attempts a b hH hM hPositive
      first second hFirst hSecond hRatio
  let total : ℝ := Fintype.card (Fin attempts → Fin (H * (2 * M)))
  change (b : ℝ) * (eventA.card / total) = (a : ℝ) * (eventB.card / total)
  calc
    (b : ℝ) * (eventA.card / total) = ((b : ℝ) * eventA.card) / total := by ring
    _ = ((a : ℝ) * eventB.card) / total := by rw [hCount]
    _ = (a : ℝ) * (eventB.card / total) := by ring

theorem fixed_selectedOutput_eq_uniform_raw
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (bound width H M offset : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M)
    (hMask : 2^(Nat.size bound) = 2 * M) (selected : Finset (Fin (2 * M))) :
    P.real {ω | SelectedOutput bound width M selected (fun index => bytes index ω) offset} =
      (uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))).real
        (rawSelectedOutputEvent H M bound 256 hM selected : Set _) := by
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
  rfl

theorem fixed_selectedOutput_ratio
    {Ω : Type*} [MeasurableSpace Ω] (P : Measure Ω) [IsProbabilityMeasure P]
    (bytes : Nat → Ω → Fin 256) (hIndependent : iIndepFun bytes P)
    (hUniform : ∀ index, HasLaw (bytes index) (uniformOn (Set.univ : Set (Fin 256))) P)
    (bound width H M offset a b : Nat)
    (hRaw : 256^width = H * (2 * M)) (hM : 0 < M) (hH : 0 < H)
    (hMask : 2^(Nat.size bound) = 2 * M) (hPositive : 0 < bound)
    (first second : Finset (Fin (2 * M)))
    (hFirst : ∀ residue ∈ first, residue.val < bound)
    (hSecond : ∀ residue ∈ second, residue.val < bound)
    (hRatio : b * first.card = a * second.card) :
    (b : ℝ) * P.real {ω | SelectedOutput bound width M first (fun index => bytes index ω) offset} =
      (a : ℝ) * P.real {ω | SelectedOutput bound width M second (fun index => bytes index ω) offset} := by
  rw [fixed_selectedOutput_eq_uniform_raw P bytes hIndependent hUniform bound width H M offset
    hRaw hM hMask first,
    fixed_selectedOutput_eq_uniform_raw P bytes hIndependent hUniform bound width H M offset
      hRaw hM hMask second]
  exact uniform_raw_selected_ratio H M bound 256 a b hH hM hPositive
    first second hFirst hSecond hRatio

end Cryptopals.Rsa39SelectedOutputRatio
