import Rsa39CursorOutputLaw
import Rsa39PrimeBands
import Rsa39KeyController
import Rsa39BoundedSampler

/-!
Exact candidate-sampler first-output counting. A bounded retry can abort;
it cannot inflate the absolute probability of an accepted non-prime core.
The quantitative prime population is a named analytic premise.
-/

namespace Cryptopals.Rsa39CandidateOutput

open Cryptopals.Rsa39FirstAcceptedLabel
open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39BoundedSampler
open Cryptopals.Rsa39SamplerMap
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39CursorOutput
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39SourceRawTable
open Cryptopals.Rsa39MillerRabinSource
open ProbabilityTheory MeasureTheory
open scoped ENNReal

set_option exponentiation.threshold 1000000
set_option maxRecDepth 10000

theorem raw_selected_fraction
    (H M bound attempts numerator denominator : Nat)
    (hH : 0 < H) (hM : 0 < M)
    (hBound : bound ≤ 2 * M) (hPositive : 0 < bound)
    (selected : Finset (Fin (2 * M)))
    (hSelected : ∀ residue ∈ selected, residue.val < bound)
    (hRatio : denominator * selected.card ≤ numerator * bound) :
    denominator * (rawSelectedOutputEvent H M bound attempts hM selected).card ≤
      numerator * Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
  let anchor : Fin (H * (2 * M)) := ⟨0, by positivity⟩
  let count := (outputEvent (rawGood H M bound) attempts anchor).card
  have hSelectedCard := rawSelectedOutputEvent_card
    H M bound attempts hH hM hPositive selected hSelected
  have hSuccessCard := raw_success_card H M bound attempts hH hM hBound hPositive
  have hTotal : (successEvent (rawGood H M bound) attempts).card ≤
      Fintype.card (Fin attempts → Fin (H * (2 * M))) :=
    (Finset.card_le_card (Finset.filter_subset _ _)).trans_eq Finset.card_univ
  calc
    denominator * (rawSelectedOutputEvent H M bound attempts hM selected).card =
        (H * count) * (denominator * selected.card) := by
      rw [hSelectedCard]; dsimp [count, anchor]; ring
    _ ≤ (H * count) * (numerator * bound) := Nat.mul_le_mul_left _ hRatio
    _ = numerator * (successEvent (rawGood H M bound) attempts).card := by
      rw [hSuccessCard]; dsimp [count, anchor]; ring
    _ ≤ numerator * Fintype.card (Fin attempts → Fin (H * (2 * M))) :=
      Nat.mul_le_mul_left numerator hTotal

theorem uniform_raw_selected_fraction
    (H M bound attempts numerator denominator : Nat)
    (hH : 0 < H) (hM : 0 < M) (hDenominator : 0 < denominator)
    (hBound : bound ≤ 2 * M) (hPositive : 0 < bound)
    (selected : Finset (Fin (2 * M)))
    (hSelected : ∀ residue ∈ selected, residue.val < bound)
    (hRatio : denominator * selected.card ≤ numerator * bound) :
    (uniformOn (Set.univ : Set (Fin attempts → Fin (H * (2 * M))))).real
      (rawSelectedOutputEvent H M bound attempts hM selected : Set _) ≤
        (numerator : ℝ) / denominator := by
  let event := rawSelectedOutputEvent H M bound attempts hM selected
  have hUniform := uniformOn_apply_finset
    (s := (Finset.univ : Finset (Fin attempts → Fin (H * (2 * M))))) (t := event)
  simp only [Finset.univ_inter, Finset.card_univ] at hUniform
  have hRatioMeasure : uniformOn
      (Set.univ : Set (Fin attempts → Fin (H * (2 * M)))) (event : Set _) =
        (event.card : ENNReal) / Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
    simpa using hUniform
  rw [measureReal_def, hRatioMeasure]
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  have hCount : (denominator : ℝ) * event.card ≤
      (numerator : ℝ) * Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
    exact_mod_cast raw_selected_fraction H M bound attempts numerator denominator
      hH hM hBound hPositive selected hSelected hRatio
  have hTotal : (0 : ℝ) < Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
    rw [Fintype.card_pi_const, Fintype.card_fin]; positivity
  have hDen : (0 : ℝ) < denominator := by exact_mod_cast hDenominator
  apply (div_le_iff₀ hTotal).mpr
  rw [div_mul_eq_mul_div]
  apply (le_div_iff₀ hDen).mpr
  simpa only [mul_comm] using hCount

theorem sampleLoop_selected_iff
    (bound width H M cursor : Nat) (bytes : Nat → Fin 256)
    (hM : 0 < M) (hRaw : 256^width = H * (2 * M))
    (hMask : 2^(Nat.size bound) = 2 * M)
    (selected : Finset (Fin (2 * M))) :
    (∃ residue ∈ selected,
      (sampleLoop bound width bytes 256 cursor).1 = some residue.val) ↔
      (fun attempt : Fin 256 => Fin.cast hRaw
        (sourceRawTableEquiv cursor width (fun index => bytes index.val) attempt)) ∈
          rawSelectedOutputEvent H M bound 256 hM selected := by
  let table : Fin 256 → Fin (H * (2 * M)) := fun attempt =>
    Fin.cast hRaw (sourceRawTableEquiv cursor width (fun index => bytes index.val) attempt)
  have hOutput := sampleLoop_value_eq_raw_table bound width H M cursor bytes hRaw hMask
  change (∃ residue ∈ selected,
    (sampleLoop bound width bytes 256 cursor).1 = some residue.val) ↔
      table ∈ rawSelectedOutputEvent H M bound 256 hM selected
  rw [rawSelectedOutputEvent, selectedOutputEvent_iff]
  constructor
  · rintro ⟨residue, hMember, hSome⟩
    rw [hOutput] at hSome
    cases hFirst : firstGood (rawGood H M bound) (List.ofFn table) with
    | none => rw [hFirst] at hSome; cases hSome
    | some raw =>
        rw [hFirst] at hSome
        simp only [Option.map_some, Option.some.injEq] at hSome
        have hResidue : maskedWord H M hM raw = residue := Fin.ext hSome
        exact ⟨raw, by simpa [selectedRawWords, hResidue] using hMember, rfl⟩
  · rintro ⟨raw, hMember, hFirst⟩
    refine ⟨maskedWord H M hM raw, ?_, ?_⟩
    · simpa [selectedRawWords] using hMember
    · rw [hOutput, hFirst]; rfl

def nonPrimeCores : Finset (Fin (2^1022)) := Finset.univ \ primeCores

def nonPrimeResidues : Finset (Fin (2 * (4 * 2^1022))) :=
  acceptedCoreEvent (2^1022) (by positivity) nonPrimeCores

theorem nonPrimeResidues_iff (residue : Fin (2 * (4 * 2^1022))) :
    residue ∈ nonPrimeResidues ↔ residue.val < 2^1024 ∧
      Cryptopals.Rsa39KeyController.coreOfWord residue.val ∉ primeCores := by
  have hPower : 4 * 2^1022 = 2^1024 := by decide
  simp only [nonPrimeResidues, acceptedCoreEvent, Finset.mem_image,
    Finset.mem_filter, Finset.mem_univ, true_and]
  constructor
  · rintro ⟨word, hCore, hEqual⟩
    have hValue := congrArg Fin.val hEqual
    change word.val = residue.val at hValue
    constructor
    · have := word.isLt; omega
    · have hNot := (Finset.mem_sdiff.mp hCore).2
      change Cryptopals.Rsa39KeyController.coreOfWord word.val ∉ primeCores at hNot
      rwa [hValue] at hNot
  · rintro ⟨hRange, hNot⟩
    have hRange' : residue.val < 4 * 2^1022 := by omega
    refine ⟨⟨residue.val, hRange'⟩, ?_, Fin.ext rfl⟩
    apply Finset.mem_sdiff.mpr
    exact ⟨Finset.mem_univ _, hNot⟩

theorem nonPrimeResidues_below :
    ∀ residue ∈ nonPrimeResidues, residue.val < 4 * 2^1022 := by
  intro residue hMember
  have hRange := ((nonPrimeResidues_iff residue).mp hMember).1
  omega

theorem nonPrimeResidues_fraction (hPrime : PrimePopulationLowerBound) :
    800 * nonPrimeResidues.card ≤ 799 * (4 * 2^1022) := by
  have hCard : nonPrimeCores.card = 2^1022 - primeCores.card := by
    simp only [nonPrimeCores, Finset.card_sdiff, Finset.inter_univ,
      Finset.card_univ, Fintype.card_fin]
  have hUpper : primeCores.card ≤ 2^1022 := by
    simpa using (Finset.card_le_card (Finset.subset_univ primeCores))
  change 2^1022 ≤ 800 * primeCores.card at hPrime
  rw [nonPrimeResidues, acceptedCoreEvent_card, hCard]
  omega

theorem uniform_candidate_nonprime_probability (hPrime : PrimePopulationLowerBound) :
    (uniformOn (Set.univ : Set (Fin 256 → Fin (128 * (2 * (4 * 2^1022)))))).real
      (rawSelectedOutputEvent 128 (4 * 2^1022) (4 * 2^1022) 256
        (by positivity) nonPrimeResidues : Set _) ≤ (799 : ℝ) / 800 := by
  exact uniform_raw_selected_fraction 128 (4 * 2^1022) (4 * 2^1022)
    256 799 800 (by positivity) (by positivity) (by decide)
    (by omega) (by positivity) nonPrimeResidues nonPrimeResidues_below
    (nonPrimeResidues_fraction hPrime)

end Cryptopals.Rsa39CandidateOutput
