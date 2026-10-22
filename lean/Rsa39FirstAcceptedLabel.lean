import Rsa39FirstPrimeLaw
import Rsa39ByteSampler
import Rsa39WitnessTable
import Mathlib.Probability.UniformOn

/-!
The bounded rejection sampler stops at the first acceptable raw word. Its
output is uniform over accepted *labels* when each label has the same number
of acceptable raw preimages. This is finite table counting; the OS-byte and
adaptive-call law is handled separately.
-/

namespace Cryptopals.Rsa39FirstAcceptedLabel

open Cryptopals.Rsa39FirstPrimeLaw
open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39WitnessTable
open Cryptopals.Rsa39MillerRabinSource
open ProbabilityTheory MeasureTheory
open scoped ENNReal

variable {Candidate Label : Type*}
variable [Fintype Candidate] [DecidableEq Candidate] [DecidableEq Label]

def goodLabelFiber (good : Candidate → Bool) (label : Candidate → Label)
    (target : Label) : Finset Candidate :=
  (goodValues good).filter (fun value => label value = target)

def labelOutputEvent (good : Candidate → Bool)
    (label : Candidate → Label) (attempts : Nat) (target : Label) :
    Finset (Fin attempts → Candidate) :=
  (goodLabelFiber good label target).biUnion
    (outputEvent good attempts)

theorem labelOutputEvent_iff (good : Candidate → Bool)
    (label : Candidate → Label) (attempts : Nat) (target : Label)
    (draws : Fin attempts → Candidate) :
    draws ∈ labelOutputEvent good label attempts target ↔
      ∃ value, firstGood good (List.ofFn draws) = some value ∧
        label value = target := by
  simp only [labelOutputEvent, goodLabelFiber, goodValues,
    outputEvent, Finset.mem_biUnion, Finset.mem_filter,
    Finset.mem_univ, true_and]
  constructor
  · rintro ⟨value, ⟨_, hLabel⟩, hOutput⟩
    exact ⟨value, hOutput, hLabel⟩
  · rintro ⟨value, hOutput, hLabel⟩
    exact ⟨value, ⟨firstGood_output_good good _ value hOutput,
      hLabel⟩, hOutput⟩

/-- Every accepted label has its raw-fiber size times the same first-hit
table count. The trial cap does not bias one accepted label over another. -/
theorem labelOutputEvent_card
    (good : Candidate → Bool) (label : Candidate → Label)
    (attempts : Nat) (target : Label) (anchor : Candidate)
    (hAnchor : good anchor = true) :
    (labelOutputEvent good label attempts target).card =
      (goodLabelFiber good label target).card *
        (outputEvent good attempts anchor).card := by
  have hDisjoint :
      ((goodLabelFiber good label target : Finset Candidate) : Set Candidate).PairwiseDisjoint
        (outputEvent good attempts) := by
    intro first _ second _ hDistinct
    exact outputEvent_disjoint good attempts first second hDistinct
  rw [labelOutputEvent, Finset.card_biUnion hDisjoint]
  calc
    ∑ value ∈ goodLabelFiber good label target,
        (outputEvent good attempts value).card =
      ∑ _value ∈ goodLabelFiber good label target,
        (outputEvent good attempts anchor).card := by
          apply Finset.sum_congr rfl
          intro value hValue
          exact all_good_outputs_equiprobable good attempts value anchor
            (Finset.mem_filter.mp
              (Finset.mem_filter.mp hValue).1).2 hAnchor
    _ = (goodLabelFiber good label target).card *
          (outputEvent good attempts anchor).card := by simp

def selectedOutputEvent (good : Candidate → Bool)
    (attempts : Nat) (selected : Finset Candidate) :
    Finset (Fin attempts → Candidate) :=
  selected.biUnion (outputEvent good attempts)

theorem selectedOutputEvent_iff
    (good : Candidate → Bool) (attempts : Nat)
    (selected : Finset Candidate) (draws : Fin attempts → Candidate) :
    draws ∈ selectedOutputEvent good attempts selected ↔
      ∃ value ∈ selected,
        firstGood good (List.ofFn draws) = some value := by
  simp [selectedOutputEvent, outputEvent]

theorem selectedOutputEvent_card
    (good : Candidate → Bool) (attempts : Nat)
    (selected : Finset Candidate) (anchor : Candidate)
    (hSelected : ∀ value ∈ selected, good value = true)
    (hAnchor : good anchor = true) :
    (selectedOutputEvent good attempts selected).card =
      selected.card * (outputEvent good attempts anchor).card := by
  have hDisjoint :
      ((selected : Finset Candidate) : Set Candidate).PairwiseDisjoint
        (outputEvent good attempts) := by
    intro first _ second _ hDistinct
    exact outputEvent_disjoint good attempts first second hDistinct
  rw [selectedOutputEvent, Finset.card_biUnion hDisjoint]
  calc
    ∑ value ∈ selected, (outputEvent good attempts value).card =
      ∑ _value ∈ selected, (outputEvent good attempts anchor).card := by
        apply Finset.sum_congr rfl
        intro value hValue
        exact all_good_outputs_equiprobable good attempts
          value anchor (hSelected value hValue) hAnchor
    _ = selected.card * (outputEvent good attempts anchor).card := by simp

def rawGood (H M bound : Nat) (raw : Fin (H * (2 * M))) : Bool :=
  decide (raw.val % (2 * M) < bound)

def acceptedResidues (M bound : Nat) : Finset (Fin (2 * M)) :=
  Finset.univ.filter (fun residue => residue.val < bound)

def selectedRawWords (H M : Nat) (selected : Finset (Fin (2 * M)))
    (hM : 0 < M) : Finset (Fin (H * (2 * M))) :=
  Finset.univ.filter (fun raw => maskedWord H M hM raw ∈ selected)

theorem acceptedResidues_card (M bound : Nat)
    (hBound : bound ≤ 2 * M) :
    (acceptedResidues M bound).card = bound := by
  simp only [acceptedResidues]
  rw [← Fintype.card_subtype]
  exact Fintype.card_fin_lt_of_le hBound

theorem selectedRawWords_card (H M : Nat) (hM : 0 < M)
    (selected : Finset (Fin (2 * M))) :
    (selectedRawWords H M selected hM).card = H * selected.card :=
  raw_event_card H M hM selected

theorem goodRawWords_eq_selectedRawWords
    (H M bound : Nat) (hM : 0 < M) :
    goodValues (rawGood H M bound) =
      selectedRawWords H M (acceptedResidues M bound) hM := by
  ext raw
  simp [goodValues, rawGood, selectedRawWords,
    acceptedResidues, maskedWord]

theorem raw_success_card
    (H M bound attempts : Nat)
    (hH : 0 < H) (hM : 0 < M)
    (hBound : bound ≤ 2 * M) (hBoundPositive : 0 < bound) :
    (successEvent (rawGood H M bound) attempts).card =
      H * bound *
        (outputEvent (rawGood H M bound) attempts
          (⟨0, by positivity⟩ : Fin (H * (2 * M)))).card := by
  have hAnchor : rawGood H M bound
      (⟨0, by positivity⟩ : Fin (H * (2 * M))) = true := by
    simp [rawGood, hBoundPositive]
  rw [successEvent_card _ attempts _ hAnchor,
    goodRawWords_eq_selectedRawWords H M bound hM,
    selectedRawWords_card H M hM,
    acceptedResidues_card M bound hBound]

def rawSelectedOutputEvent (H M bound attempts : Nat)
    (hM : 0 < M) (selected : Finset (Fin (2 * M))) :
    Finset (Fin attempts → Fin (H * (2 * M))) :=
  selectedOutputEvent (rawGood H M bound) attempts
    (selectedRawWords H M selected hM)

theorem rawSelectedOutputEvent_card
    (H M bound attempts : Nat) (hH : 0 < H) (hM : 0 < M)
    (hBoundPositive : 0 < bound)
    (selected : Finset (Fin (2 * M)))
    (hSelected : ∀ residue ∈ selected, residue.val < bound) :
    (rawSelectedOutputEvent H M bound attempts hM selected).card =
      H * selected.card *
        (outputEvent (rawGood H M bound) attempts
          (⟨0, by positivity⟩ : Fin (H * (2 * M)))).card := by
  have hAnchor : rawGood H M bound
      (⟨0, by positivity⟩ : Fin (H * (2 * M))) = true := by
    simp [rawGood, hBoundPositive]
  rw [rawSelectedOutputEvent,
    selectedOutputEvent_card _ attempts _ _
      (by
        intro raw hRaw
        have hResidue := (Finset.mem_filter.mp hRaw).2
        simpa [rawGood, maskedWord] using
          hSelected (maskedWord H M hM raw) hResidue)
      hAnchor,
    selectedRawWords_card H M hM]

/-- Truncating rejection sampling at any fixed attempt count cannot increase
the absolute chance of a selected accepted residue above its ideal fraction.
The all-rejected event is excluded here and charged separately. -/
theorem raw_selected_quarter_fraction
    (H M bound attempts : Nat) (hH : 0 < H) (hM : 0 < M)
    (hBound : bound ≤ 2 * M) (hBoundPositive : 0 < bound)
    (selected : Finset (Fin (2 * M)))
    (hSelected : ∀ residue ∈ selected, residue.val < bound)
    (hQuarter : 4 * selected.card ≤ bound) :
    4 * (rawSelectedOutputEvent H M bound attempts hM selected).card ≤
      Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
  let anchor : Fin (H * (2 * M)) := ⟨0, by positivity⟩
  let anchorCount :=
    (outputEvent (rawGood H M bound) attempts anchor).card
  have hSelectedCard := rawSelectedOutputEvent_card
    H M bound attempts hH hM hBoundPositive selected hSelected
  have hSuccessCard := raw_success_card
    H M bound attempts hH hM hBound hBoundPositive
  have hScaled :
      4 * (H * selected.card * anchorCount) ≤
        H * bound * anchorCount := by
    calc
      4 * (H * selected.card * anchorCount) =
          (H * anchorCount) * (4 * selected.card) := by ring
      _ ≤ (H * anchorCount) * bound :=
        Nat.mul_le_mul_left _ hQuarter
      _ = H * bound * anchorCount := by ring
  have hSuccessSubset :
      (successEvent (rawGood H M bound) attempts).card ≤
        Fintype.card (Fin attempts → Fin (H * (2 * M))) := by
    exact (Finset.card_le_card (Finset.filter_subset _ _)).trans_eq
      (Finset.card_univ)
  calc
    4 * (rawSelectedOutputEvent H M bound attempts hM selected).card =
        4 * (H * selected.card * anchorCount) := by
      rw [hSelectedCard]
    _ ≤ H * bound * anchorCount := hScaled
    _ = (successEvent (rawGood H M bound) attempts).card := by
      simpa [anchor, anchorCount] using hSuccessCard.symm
    _ ≤ Fintype.card (Fin attempts → Fin (H * (2 * M))) :=
      hSuccessSubset

def selectedWitnessResidues (modulus M : Nat) :
    Finset (Fin (2 * M)) :=
  Finset.univ.filter (fun residue =>
    residue.val < modulus - 3 ∧
      witnessPass modulus (2 + residue.val) = true)

theorem selectedWitnessResidues_card (modulus M : Nat)
    (hBound : modulus - 3 ≤ 2 * M) :
    (selectedWitnessResidues modulus M).card =
      (passingSamples modulus).card := by
  apply Finset.card_bij
    (fun residue hMember =>
      (⟨residue.val,
        (Finset.mem_filter.mp hMember).2.1⟩ : Fin (modulus - 3)))
  · intro residue hMember
    simpa [passingSamples] using
      (Finset.mem_filter.mp hMember).2.2
  · intro first _ second _ hEqual
    exact Fin.ext (Fin.mk.inj hEqual)
  · intro sample hSample
    refine ⟨⟨sample.val, by omega⟩, ?_, ?_⟩
    · simp only [selectedWitnessResidues, Finset.mem_filter,
        Finset.mem_univ, true_and]
      exact ⟨sample.isLt, by simpa [passingSamples] using hSample⟩
    · rfl

/-- One 256-try witness sampler, including its high raw bytes and early
acceptance, outputs a base passing the composite strong test on at most a
quarter of raw tables under the published strong-liar premise. Abort tables
are disjoint and have their separately proved `2^-256` bound. -/
theorem one_witness_raw_quarter
    (modulus H M : Nat) (hH : 0 < H) (hM : 0 < M)
    (hBound : modulus - 3 ≤ 2 * M)
    (hPositive : 0 < modulus - 3)
    (hQuarter : 4 * (passingSamples modulus).card ≤ modulus - 3) :
    4 * (rawSelectedOutputEvent H M (modulus - 3) 256 hM
      (selectedWitnessResidues modulus M)).card ≤
        Fintype.card (Fin 256 → Fin (H * (2 * M))) := by
  apply raw_selected_quarter_fraction H M (modulus - 3) 256
    hH hM hBound hPositive (selectedWitnessResidues modulus M)
  · intro residue hResidue
    exact (Finset.mem_filter.mp hResidue).2.1
  · rw [selectedWitnessResidues_card modulus M hBound]
    exact hQuarter

theorem uniform_one_witness_raw_quarter
    (modulus H M : Nat) (hH : 0 < H) (hM : 0 < M)
    (hBound : modulus - 3 ≤ 2 * M)
    (hPositive : 0 < modulus - 3)
    (hQuarter : 4 * (passingSamples modulus).card ≤ modulus - 3)
    [MeasurableSpace (Fin 256 → Fin (H * (2 * M)))]
    [MeasurableSingletonClass (Fin 256 → Fin (H * (2 * M)))] :
    (uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))).real
      (rawSelectedOutputEvent H M (modulus - 3) 256 hM
        (selectedWitnessResidues modulus M) : Set _) ≤ (1 : ℝ) / 4 := by
  let event := rawSelectedOutputEvent H M (modulus - 3) 256 hM
    (selectedWitnessResidues modulus M)
  have hUniform := uniformOn_apply_finset
    (s := (Finset.univ : Finset (Fin 256 → Fin (H * (2 * M)))))
    (t := event)
  simp only [Finset.univ_inter, Finset.card_univ] at hUniform
  have hRatio :
      uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))
        (event : Set _) =
          (event.card : ENNReal) /
            Fintype.card (Fin 256 → Fin (H * (2 * M))) := by
    simpa using hUniform
  rw [measureReal_def, hRatio]
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]
  have hCount : (4 : ℝ) * (event.card : ℝ) ≤
      (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) := by
    exact_mod_cast one_witness_raw_quarter
      modulus H M hH hM hBound hPositive hQuarter
  have hTotalPos : (0 : ℝ) <
      (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) := by
    rw [Fintype.card_pi_const, Fintype.card_fin]
    positivity
  apply (div_le_iff₀ hTotalPos).mpr
  calc
    (event.card : ℝ) ≤
        (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) / 4 :=
      (le_div_iff₀ (by positivity : (0 : ℝ) < 4)).mpr
        (by simpa [mul_comm] using hCount)
    _ = (1 / 4 : ℝ) *
        (Fintype.card (Fin 256 → Fin (H * (2 * M))) : ℝ) := by ring

theorem uniform_one_witness_raw_quarter_of_rabin
    (modulus H M : Nat) (hH : 0 < H) (hM : 0 < M)
    (hModulus : 5 ≤ modulus) (hOdd : modulus % 2 = 1)
    (hBound : modulus - 3 ≤ 2 * M)
    (hRabin : 4 * (strongLiars modulus).card ≤ modulus - 1)
    [MeasurableSpace (Fin 256 → Fin (H * (2 * M)))]
    [MeasurableSingletonClass (Fin 256 → Fin (H * (2 * M)))] :
    (uniformOn (Set.univ : Set (Fin 256 → Fin (H * (2 * M))))).real
      (rawSelectedOutputEvent H M (modulus - 3) 256 hM
        (selectedWitnessResidues modulus M) : Set _) ≤ (1 : ℝ) / 4 := by
  exact uniform_one_witness_raw_quarter modulus H M hH hM
    hBound (by omega)
    (source_quarter_of_rabin modulus (by omega) hOdd hRabin)

theorem raw_good_label_fiber_card
    (H M bound : Nat) (hM : 0 < M)
    (target : Fin (2 * M)) (hTarget : target.val < bound) :
    (goodLabelFiber (rawGood H M bound)
      (maskedWord H M hM) target).card = H := by
  have hFiber :
      goodLabelFiber (rawGood H M bound)
        (maskedWord H M hM) target =
      (Finset.univ : Finset (Fin (H * (2 * M)))).filter
        (fun raw => raw.val % (2 * M) = target.val) := by
    ext raw
    simp only [goodLabelFiber, goodValues, Finset.mem_filter,
      Finset.mem_univ, true_and, rawGood, decide_eq_true_eq]
    constructor
    · rintro ⟨_, hLabel⟩
      exact congrArg Fin.val hLabel
    · intro hResidue
      exact ⟨by simpa only [hResidue] using hTarget,
        Fin.ext hResidue⟩
  rw [hFiber]
  exact raw_residue_fiber_count H M target

/-- A 256-attempt raw table has exactly the same number of first-accepted
tables for each accepted mask residue, even though raw words contain high
bytes that the source mask discards. -/
theorem accepted_residue_event_equiprobable
    (H M bound attempts : Nat) (hH : 0 < H) (hM : 0 < M)
    (first second : Fin (2 * M))
    (hFirst : first.val < bound) (hSecond : second.val < bound) :
    (labelOutputEvent (rawGood H M bound)
      (maskedWord H M hM) attempts first).card =
    (labelOutputEvent (rawGood H M bound)
      (maskedWord H M hM) attempts second).card := by
  let anchor : Fin (H * (2 * M)) := ⟨0, by positivity⟩
  have hAnchor : rawGood H M bound anchor = true := by
    have hBound : 0 < bound := by omega
    simp [rawGood, anchor, hBound]
  rw [labelOutputEvent_card _ _ attempts first anchor hAnchor,
    labelOutputEvent_card _ _ attempts second anchor hAnchor,
    raw_good_label_fiber_card H M bound hM first hFirst,
    raw_good_label_fiber_card H M bound hM second hSecond]

end Cryptopals.Rsa39FirstAcceptedLabel
