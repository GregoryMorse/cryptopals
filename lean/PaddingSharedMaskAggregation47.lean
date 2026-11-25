import PaddingSharedMaskSurvival47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedMaskAggregation47

open PaddingSharedSamplerTail47 PaddingSharedSamplerUniform47
open PaddingSharedSamplerMask47 PaddingSharedMaskSurvival47

/-- Distinct exact success masks have no raw-word array in common. -/
theorem exact_masks_disjoint (bound space trials : Nat)
    (first second : Finset (Fin (2 * trials))) (different : first ≠ second) :
    Disjoint (exactMask bound space trials first)
      (exactMask bound space trials second) := by
  classical
  apply Finset.disjoint_left.mpr
  intro words firstMember secondMember
  apply different
  ext index
  have firstRow := (exact_mask_mem bound space trials first words).mp firstMember index
  have secondRow := (exact_mask_mem bound space trials second words).mp secondMember index
  by_cases inFirst : index ∈ first <;> by_cases inSecond : index ∈ second <;>
    simp_all

theorem survivor_in_mask_subset (bound space trials : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound)) :
    survivorInMask bound space trials mask good ⊆
      exactMask bound space trials mask := by
  classical
  intro words member
  obtain ⟨values, _, valueMember⟩ := Finset.mem_biUnion.mp member
  exact mask_value_subset bound space trials mask mask
    (Finset.Subset.rfl) values valueMember

noncomputable def eligibleMasks (trials base : Nat) :
    Finset (Finset (Fin (2 * trials))) := by
  classical
  exact Finset.univ.filter (fun mask => base ≤ mask.card)

noncomputable def survivorAcrossMasks (bound space trials base : Nat)
    (good : Finset (Fin bound)) : Finset (SharedBlocks space trials) :=
  (eligibleMasks trials base).biUnion
    (fun mask => survivorInMask bound space trials mask good)

/-- Once the fixed-mask budget is proved, summing over every eligible success
mask spends at most the whole finite raw-word source space. -/
theorem survivor_across_masks_budget (bound space trials base events : Nat)
    (good : Finset (Fin bound)) (within : bound ≤ space) (positive : 0 < bound)
    (baseBudget : events * (bound - good.card) ^ base * 2 ^ 129 ≤ bound ^ base) :
    events * (survivorAcrossMasks bound space trials base good).card * 2 ^ 129 ≤
      Fintype.card (SharedBlocks space trials) := by
  classical
  have disjoint :
      (eligibleMasks trials base : Set (Finset (Fin (2 * trials)))).PairwiseDisjoint
        (exactMask bound space trials) := by
    intro first _ second _ different
    exact exact_masks_disjoint bound space trials first second different
  have countLe :
      (survivorAcrossMasks bound space trials base good).card ≤
        ∑ mask ∈ eligibleMasks trials base,
          (survivorInMask bound space trials mask good).card := by
    exact Finset.card_biUnion_le
  calc
    events * (survivorAcrossMasks bound space trials base good).card * 2 ^ 129 ≤
        events * (∑ mask ∈ eligibleMasks trials base,
          (survivorInMask bound space trials mask good).card) * 2 ^ 129 := by
            exact Nat.mul_le_mul_right _ (Nat.mul_le_mul_left _ countLe)
    _ = ∑ mask ∈ eligibleMasks trials base,
        events * (survivorInMask bound space trials mask good).card * 2 ^ 129 := by
          simp only [Finset.mul_sum, Finset.sum_mul]
    _ ≤ ∑ mask ∈ eligibleMasks trials base,
        (exactMask bound space trials mask).card := by
          apply Finset.sum_le_sum
          intro mask member
          have enough : base ≤ mask.card :=
            (Finset.mem_filter.mp member).2
          exact survivor_in_mask_budget bound space trials base events mask good
            within positive baseBudget enough
    _ = ((eligibleMasks trials base).biUnion
        (exactMask bound space trials)).card := by
          rw [Finset.card_biUnion disjoint]
    _ ≤ Fintype.card (SharedBlocks space trials) := Finset.card_le_univ _

end Cryptopals.PaddingSharedMaskAggregation47
