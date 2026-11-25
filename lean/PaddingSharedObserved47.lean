import PaddingSharedCandidate47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedObserved47

open UniformBelowCounting UniformBelowProduct
open PaddingSharedSamplerTail47 PaddingSharedSamplerUniform47
open PaddingSharedSamplerMask47 PaddingSharedMaskSurvival47
open PaddingSharedMaskAggregation47 PaddingSharedJoint47
open PaddingUniformBudget PaddingCandidateBudget47 PaddingSharedCandidate47

noncomputable def observedMask (bound space trials : Nat)
    (words : SharedBlocks space trials) : Finset (Fin (2 * trials)) := by
  classical
  exact Finset.univ.filter (fun index =>
    outputs bound space 3 (2 * trials) words index ≠ none)

theorem observed_mask_exact (bound space trials : Nat)
    (words : SharedBlocks space trials) :
    words ∈ exactMask bound space trials (observedMask bound space trials words) := by
  classical
  apply (exact_mask_mem bound space trials _ words).mpr
  intro index
  by_cases result : outputs bound space 3 (2 * trials) words index = none <;>
    simp [observedMask, result]

theorem observed_mask_enough (bound space trials : Nat)
    (words : SharedBlocks space trials) (notFailed : words ∉ manyFailed bound space trials) :
    trials ≤ (observedMask bound space trials words).card := by
  classical
  obtain ⟨selected, size, success⟩ :=
    enough_successful_blocks bound space trials words notFailed
  have contained : selected ⊆ observedMask bound space trials words := by
    intro index member
    have row := success index member
    have notNone : outputs bound space 3 (2 * trials) words index ≠ none := by
      simpa only [exhausted, Finset.mem_filter, Finset.mem_univ,
        true_and, outputs] using row
    simp only [observedMask, Finset.mem_filter, Finset.mem_univ,
      true_and]
    exact notNone
  have count := Finset.card_le_card contained
  omega

theorem avoiding_observed_values_survive (bound space trials : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound))
    (words : SharedBlocks space trials)
    (inMask : words ∈ exactMask bound space trials mask)
    (avoids : ∀ index (value : Fin bound), index ∈ mask →
      outputs bound space 3 (2 * trials) words index = some value.val →
        value ∉ good) :
    words ∈ survivorInMask bound space trials mask good := by
  classical
  have partition := exact_mask_partition bound space trials mask mask
    (Finset.Subset.rfl)
  rw [partition] at inMask
  obtain ⟨values, _, fiberMember⟩ := Finset.mem_biUnion.mp inMask
  have valuesAvoid : ∀ index : mask, values index ∉ good := by
    intro index
    have row := (mask_value_on_mem bound space trials mask mask values words).mp
      fiberMember index.val
    have rowEq : outputs bound space 3 (2 * trials) words index.val =
        some (values index).val := by
      simpa only [index.property, dite_true] using row
    exact avoids index.val (values index) index.property rowEq
  have selected : values ∈ avoidingMaskValues trials bound mask good := by
    simp [avoidingMaskValues, valuesAvoid]
  exact Finset.mem_biUnion.mpr ⟨values, selected, fiberMember⟩

noncomputable def observedRivalEvent (bound space trials : Nat)
    (good : Finset (Fin bound)) : Finset (SharedBlocks space trials) := by
  classical
  exact Finset.univ.filter (fun words =>
    ∀ index (value : Fin bound),
      outputs bound space 3 (2 * trials) words index = some value.val →
        value ∉ good)

noncomputable def observedFailure {R : Type} (bound space trials : Nat)
    (rivals : Finset R) (good : R → Finset (Fin bound)) :
    Finset (SharedBlocks space trials) := by
  classical
  exact manyFailed bound space trials ∪
    rivals.biUnion (fun rival => observedRivalEvent bound space trials (good rival))

/-- A failed finite-source readout is in the counted joint bad set: outside
exhaustion its actual observed success mask is eligible, and a surviving rival
avoids every distinguishing output in that mask. -/
theorem observed_failure_subset_joint {R : Type}
    (bound space trials base : Nat) (rivals : Finset R)
    (good : R → Finset (Fin bound)) (baseWithin : base ≤ trials) :
    observedFailure bound space trials rivals good ⊆
      jointBad bound space trials base rivals good := by
  classical
  intro words failure
  rcases Finset.mem_union.mp failure with exhaustedWords | rivalWords
  · exact Finset.mem_union.mpr (Or.inl exhaustedWords)
  · by_cases exhaustedWords : words ∈ manyFailed bound space trials
    · exact Finset.mem_union.mpr (Or.inl exhaustedWords)
    · obtain ⟨rival, rivalMember, observed⟩ :=
        Finset.mem_biUnion.mp rivalWords
      have avoids := (Finset.mem_filter.mp observed).2
      let mask := observedMask bound space trials words
      have enough : base ≤ mask.card :=
        baseWithin.trans (observed_mask_enough bound space trials words exhaustedWords)
      have eligible : mask ∈ eligibleMasks trials base := by
        simp [eligibleMasks, enough]
      have inMask := observed_mask_exact bound space trials words
      have survives : words ∈ survivorInMask bound space trials mask (good rival) := by
        apply avoiding_observed_values_survive bound space trials mask
          (good rival) words inMask
        intro index value _ result
        exact avoids index value result
      apply Finset.mem_union.mpr
      right
      apply Finset.mem_biUnion.mpr
      refine ⟨rival, rivalMember, ?_⟩
      exact Finset.mem_biUnion.mpr ⟨mask, eligible, survives⟩

theorem observed_failure_budget {R : Type}
    (bound space trials base events : Nat) (rivals : Finset R)
    (good : R → Finset (Fin bound))
    (within : bound ≤ space) (half : space ≤ 2 * bound)
    (positive : 0 < bound) (enoughTrials : 129 ≤ trials)
    (baseWithin : base ≤ trials)
    (positiveEvents : 0 < events) (rivalCount : rivals.card ≤ events)
    (baseBudget : ∀ rival ∈ rivals,
      events * (bound - (good rival).card) ^ base * 2 ^ 129 ≤ bound ^ base) :
    (observedFailure bound space trials rivals good).card * 2 ^ 128 ≤
      Fintype.card (SharedBlocks space trials) := by
  have covered := observed_failure_subset_joint bound space trials base
    rivals good baseWithin
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card covered)).trans
    (joint_bad_budget bound space trials base events rivals good within half
      positive enoughTrials positiveEvents rivalCount baseBudget)

/-- For the challenge's canonical message and candidate set, the observable
event of source exhaustion or an uneliminated distinct rival is at most
2^-128 of the finite shared raw-word source. -/
theorem candidate_observed_failure_budget (message inverse b : Int)
    (population space : Nat) (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (canonicalMessage : 0 ≤ message ∧ message < (population : Int))
    (inverseLaw : (message * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (positive : 0 < population) :
    (observedFailure population space (candidateTrials candidates.card)
      (rivals population message candidates)
      (fun rival => goodQueries message (rival.val : Int) b population)).card *
        2 ^ 128 ≤ Fintype.card
          (SharedBlocks space (candidateTrials candidates.card)) := by
  let base := candidateTrials candidates.card
  have covered := observed_failure_subset_joint population space base base
    (rivals population message candidates)
    (fun rival => goodQueries message (rival.val : Int) b population) le_rfl
  exact (Nat.mul_le_mul_right _ (Finset.card_le_card covered)).trans
    (candidate_joint_bad_budget message inverse b population space candidates
      largeB even wide byteWidth canonicalMessage inverseLaw within half positive)

end Cryptopals.PaddingSharedObserved47
