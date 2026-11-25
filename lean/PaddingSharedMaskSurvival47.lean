import PaddingSharedSamplerMask47
import CollisionUniformCounting

set_option autoImplicit false

namespace Cryptopals.PaddingSharedMaskSurvival47

open PaddingSharedSamplerTail47 PaddingSharedSamplerUniform47
open PaddingSharedSamplerMask47

noncomputable def avoidingMaskEquiv (trials bound : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound)) :
    {values : mask → Fin bound // ∀ index, values index ∉ good} ≃
      (mask → {value : Fin bound // value ∉ good}) := by
  classical
  exact {
    toFun := fun values index => ⟨values.val index, values.property index⟩
    invFun := fun values =>
      ⟨fun index => (values index).val, fun index => (values index).property⟩
    left_inv := fun _ => rfl
    right_inv := fun _ => rfl }

noncomputable def avoidingMaskValues (trials bound : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound)) :
    Finset (mask → Fin bound) := by
  classical
  exact Finset.univ.filter (fun values => ∀ index, values index ∉ good)

theorem avoiding_mask_values_card (trials bound : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound)) :
    (avoidingMaskValues trials bound mask good).card =
      (bound - good.card) ^ mask.card := by
  classical
  change ((Finset.univ : Finset (mask → Fin bound)).filter
    (fun values => ∀ index, values index ∉ good)).card = _
  rw [← Fintype.card_subtype]
  rw [Fintype.card_congr (avoidingMaskEquiv trials bound mask good)]
  simp

/-- Within one exact success mask, every successful block avoids the supplied
set of distinguishing accepted values. -/
noncomputable def survivorInMask (bound space trials : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound)) :
    Finset (SharedBlocks space trials) :=
  (avoidingMaskValues trials bound mask good).biUnion
    (maskValueOn bound space trials mask mask)

/-- A fixed-mask survivor fiber has the exact IID avoidance mass. The proof
uses the checked mask partition and its equal accepted-value multiplicities. -/
theorem survivor_in_mask_count_identity (bound space trials : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound))
    (within : bound ≤ space) (positive : 0 < bound) :
    (survivorInMask bound space trials mask good).card * bound ^ mask.card =
      (bound - good.card) ^ mask.card * (exactMask bound space trials mask).card := by
  classical
  have disjoint :
      (avoidingMaskValues trials bound mask good : Set (mask → Fin bound)).PairwiseDisjoint
        (maskValueOn bound space trials mask mask) := by
    intro first _ second _ different
    exact mask_value_disjoint bound space trials mask mask first second different
  rw [survivorInMask, Finset.card_biUnion disjoint]
  rw [Finset.sum_mul]
  calc
    (∑ values ∈ avoidingMaskValues trials bound mask good,
        (maskValueOn bound space trials mask mask values).card * bound ^ mask.card) =
      ∑ _values ∈ avoidingMaskValues trials bound mask good,
        (exactMask bound space trials mask).card := by
          apply Finset.sum_congr rfl
          intro values _
          exact exact_mask_conditional_uniform bound space trials mask mask
            (Finset.Subset.rfl) within positive values
    _ = (avoidingMaskValues trials bound mask good).card *
        (exactMask bound space trials mask).card := by simp
    _ = (bound - good.card) ^ mask.card *
        (exactMask bound space trials mask).card := by
          rw [avoiding_mask_values_card]

/-- Extra successful blocks cannot increase a rival's union-bound mass when
each accepted output lies in a finite population. -/
theorem avoidance_budget_extra (bound bad events base extra : Nat)
    (badWithin : bad ≤ bound)
    (baseBudget : events * bad ^ base * 2 ^ 129 ≤ bound ^ base) :
    events * bad ^ (base + extra) * 2 ^ 129 ≤ bound ^ (base + extra) := by
  calc
    events * bad ^ (base + extra) * 2 ^ 129 =
        (events * bad ^ base * 2 ^ 129) * bad ^ extra := by
          rw [pow_add]
          ac_rfl
    _ ≤ bound ^ base * bad ^ extra :=
      Nat.mul_le_mul_right _ baseBudget
    _ ≤ bound ^ base * bound ^ extra :=
      Nat.mul_le_mul_left _ (Nat.pow_le_pow_left badWithin extra)
    _ = bound ^ (base + extra) := by rw [pow_add]

/-- One fixed success mask spends at most its own raw-word mass on a rival,
provided it contains the budgeted number of successful blocks. -/
theorem survivor_in_mask_budget (bound space trials base events : Nat)
    (mask : Finset (Fin (2 * trials))) (good : Finset (Fin bound))
    (within : bound ≤ space) (positive : 0 < bound)
    (baseBudget : events * (bound - good.card) ^ base * 2 ^ 129 ≤ bound ^ base)
    (enough : base ≤ mask.card) :
    events * (survivorInMask bound space trials mask good).card * 2 ^ 129 ≤
      (exactMask bound space trials mask).card := by
  have badWithin : bound - good.card ≤ bound := Nat.sub_le _ _
  have extended := avoidance_budget_extra bound (bound - good.card)
    events base (mask.card - base) badWithin baseBudget
  rw [Nat.add_sub_of_le enough] at extended
  have count := survivor_in_mask_count_identity bound space trials mask good
    within positive
  have scaled :
      (events * (survivorInMask bound space trials mask good).card * 2 ^ 129) *
          bound ^ mask.card ≤
        (exactMask bound space trials mask).card * bound ^ mask.card := by
    calc
      _ = events * 2 ^ 129 *
          ((survivorInMask bound space trials mask good).card * bound ^ mask.card) :=
            by ac_rfl
      _ = events * 2 ^ 129 *
          ((bound - good.card) ^ mask.card * (exactMask bound space trials mask).card) :=
            by rw [count]
      _ = (events * (bound - good.card) ^ mask.card * 2 ^ 129) *
          (exactMask bound space trials mask).card := by ac_rfl
      _ ≤ bound ^ mask.card * (exactMask bound space trials mask).card :=
        Nat.mul_le_mul_right _ extended
      _ = _ := by ac_rfl
  have scaled' : bound ^ mask.card *
      (events * (survivorInMask bound space trials mask good).card * 2 ^ 129) ≤
      bound ^ mask.card * (exactMask bound space trials mask).card := by
    simpa only [Nat.mul_comm] using scaled
  exact Nat.le_of_mul_le_mul_left scaled' (pow_pos positive _)

end Cryptopals.PaddingSharedMaskSurvival47
