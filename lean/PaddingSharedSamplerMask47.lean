import PaddingSharedSamplerUniform47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedSamplerMask47

open UniformBelowSource UniformBelowCounting UniformBelowProduct
open PaddingSharedSamplerTail47 PaddingSharedSamplerUniform47

theorem exact_mask_mem (bound space trials : Nat)
    (mask : Finset (Fin (2 * trials))) (words : SharedBlocks space trials) :
    words ∈ exactMask bound space trials mask ↔
      ∀ index,
        if index ∈ mask then outputs bound space 3 (2 * trials) words index ≠ none
        else outputs bound space 3 (2 * trials) words index = none := by
  classical
  rw [exactMask, Fintype.mem_piFinset]
  apply forall_congr'
  intro index
  by_cases member : index ∈ mask
  · simp only [member, ite_true, succeeded, Finset.mem_filter,
      Finset.mem_univ, true_and, outputs]
  · simp only [member, ite_false, exhausted, Finset.mem_filter,
      Finset.mem_univ, true_and, outputs]

theorem mask_value_on_mem (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (values : selected → Fin bound) (words : SharedBlocks space trials) :
    words ∈ maskValueOn bound space trials mask selected values ↔
      ∀ index,
        if member : index ∈ selected then
          outputs bound space 3 (2 * trials) words index =
            some (values ⟨index, member⟩).val
        else if index ∈ mask then
          outputs bound space 3 (2 * trials) words index ≠ none
        else outputs bound space 3 (2 * trials) words index = none := by
  classical
  rw [maskValueOn, Fintype.mem_piFinset]
  apply forall_congr'
  intro index
  by_cases member : index ∈ selected
  · simp only [member, dite_true, valueEvent, Finset.mem_filter,
      Finset.mem_univ, true_and, outputs]
  · simp only [member, dite_false]
    by_cases inMask : index ∈ mask
    · simp only [inMask, ite_true, succeeded, Finset.mem_filter,
        Finset.mem_univ, true_and, outputs]
    · simp only [inMask, ite_false, exhausted, Finset.mem_filter,
        Finset.mem_univ, true_and, outputs]

theorem mask_value_subset (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (inside : selected ⊆ mask) (values : selected → Fin bound) :
    maskValueOn bound space trials mask selected values ⊆
      exactMask bound space trials mask := by
  intro words member
  apply (exact_mask_mem bound space trials mask words).mpr
  intro index
  have row := (mask_value_on_mem bound space trials mask selected values words).mp
    member index
  by_cases selectedMember : index ∈ selected
  · have maskMember : index ∈ mask := inside selectedMember
    simp only [selectedMember, dite_true] at row
    simp only [maskMember, ite_true]
    rw [row]
    exact Option.some_ne_none _
  · simpa only [selectedMember, dite_false] using row

/-- Exact success-mask words partition by the accepted tuple on any fixed
subset of successful positions. The subset can later be chosen as a function
of the mask, but never of the accepted values. -/
theorem exact_mask_partition (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (inside : selected ⊆ mask) :
    exactMask bound space trials mask =
      (Finset.univ : Finset (selected → Fin bound)).biUnion
        (maskValueOn bound space trials mask selected) := by
  classical
  ext words
  constructor
  · intro maskMember
    have rows := (exact_mask_mem bound space trials mask words).mp maskMember
    have each : ∀ index : selected, ∃ value : Fin bound,
        outputs bound space 3 (2 * trials) words index.val = some value.val := by
      intro index
      have inMask : index.val ∈ mask := inside index.property
      have nonempty : outputs bound space 3 (2 * trials) words index.val ≠ none := by
        simpa only [inMask, ite_true] using rows index.val
      cases found : outputs bound space 3 (2 * trials) words index.val with
      | none => exact False.elim (nonempty found)
      | some value =>
          have range := answer_in_range bound
            ((List.ofFn (words index.val)).map Fin.val) value found
          exact ⟨⟨value, range⟩, rfl⟩
    choose values found using each
    apply Finset.mem_biUnion.mpr
    refine ⟨values, Finset.mem_univ _, ?_⟩
    apply (mask_value_on_mem bound space trials mask selected values words).mpr
    intro index
    by_cases selectedMember : index ∈ selected
    · simp only [selectedMember, dite_true]
      exact found ⟨index, selectedMember⟩
    · simpa only [selectedMember, dite_false] using rows index
  · intro unionMember
    obtain ⟨values, _, member⟩ := Finset.mem_biUnion.mp unionMember
    exact mask_value_subset bound space trials mask selected inside values member

theorem mask_value_disjoint (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (first second : selected → Fin bound) (different : first ≠ second) :
    Disjoint (maskValueOn bound space trials mask selected first)
      (maskValueOn bound space trials mask selected second) := by
  classical
  apply Finset.disjoint_left.mpr
  intro words before after
  apply different
  funext index
  have firstRead :=
    (mask_value_on_mem bound space trials mask selected first words).mp before index.val
  have secondRead :=
    (mask_value_on_mem bound space trials mask selected second words).mp after index.val
  simp only [index.property, dite_true] at firstRead secondRead
  apply Fin.ext
  exact Option.some.inj (firstRead.symm.trans secondRead)

/-- Exact conditional uniformity: every selected accepted tuple has equal
multiplicity in an exact success-mask fiber. This is a finite count identity,
not an independence hypothesis. -/
theorem exact_mask_conditional_uniform (bound space trials : Nat)
    (mask selected : Finset (Fin (2 * trials)))
    (inside : selected ⊆ mask) (within : bound ≤ space)
    (positive : 0 < bound) (values : selected → Fin bound) :
    (maskValueOn bound space trials mask selected values).card *
        bound ^ selected.card = (exactMask bound space trials mask).card := by
  classical
  let anchor : selected → Fin bound := fun _ => ⟨0, positive⟩
  have disjoint :
      ((Finset.univ : Finset (selected → Fin bound)) : Set (selected → Fin bound)).PairwiseDisjoint
        (maskValueOn bound space trials mask selected) := by
    intro first _ second _ different
    exact mask_value_disjoint bound space trials mask selected first second different
  have partitionCard : (exactMask bound space trials mask).card =
      ∑ picked : selected → Fin bound,
        (maskValueOn bound space trials mask selected picked).card := by
    rw [exact_mask_partition bound space trials mask selected inside]
    exact Finset.card_biUnion disjoint
  have constantCard :
      (∑ picked : selected → Fin bound,
        (maskValueOn bound space trials mask selected picked).card) =
      bound ^ selected.card * (maskValueOn bound space trials mask selected anchor).card := by
    calc
      _ = ∑ _picked : selected → Fin bound,
          (maskValueOn bound space trials mask selected anchor).card := by
        apply Finset.sum_congr rfl
        intro picked _
        exact mask_value_card_independent bound space trials mask selected
          picked anchor within positive
      _ = _ := by simp
  calc
    (maskValueOn bound space trials mask selected values).card *
        bound ^ selected.card =
      bound ^ selected.card * (maskValueOn bound space trials mask selected anchor).card := by
        rw [mask_value_card_independent bound space trials mask selected
          values anchor within positive]
        ac_rfl
    _ = (exactMask bound space trials mask).card := by
      rw [partitionCard, constantCard]

end Cryptopals.PaddingSharedSamplerMask47
