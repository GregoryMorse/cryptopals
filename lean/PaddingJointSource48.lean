import PaddingAdaptiveResumeJoin129

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingJointSource48

/-- A finite product experiment fails if the first source is bad, or the
    controller source is bad for the selected first-source outcome. -/
noncomputable def badPairs {α β : Type*} [Fintype α] [Fintype β]
    (badFirst : Finset α) (badSecond : α → Finset β) : Finset (α × β) := by
  classical
  exact Finset.univ.filter (fun pair =>
    pair.1 ∈ badFirst ∨ pair.2 ∈ badSecond pair.1)

/-- Two 129-bit conditional allocations give a 128-bit whole-source bound.
    The second bad event may depend arbitrarily on the first draw. -/
theorem bad_pairs_count_128 {α β : Type*} [Fintype α] [Fintype β]
    (badFirst : Finset α) (badSecond : α → Finset β)
    (firstBound : badFirst.card * 2 ^ 129 ≤ Fintype.card α)
    (secondBound : ∀ a, (badSecond a).card * 2 ^ 129 ≤ Fintype.card β) :
    (badPairs badFirst badSecond).card * 2 ^ 128 ≤
      Fintype.card α * Fintype.card β := by
  classical
  let fibers : Finset (α × β) :=
    Finset.univ.biUnion (fun a : α => ({a} : Finset α).product (badSecond a))
  have disjointFibers : Set.PairwiseDisjoint (Finset.univ : Finset α)
      (fun a : α => ({a} : Finset α).product (badSecond a)) := by
    intro a _ c _ distinct
    apply Finset.disjoint_left.mpr
    intro pair first second
    have firstEq : pair.1 = a := (Finset.mem_product.mp first).1 |> Finset.mem_singleton.mp
    have secondEq : pair.1 = c := (Finset.mem_product.mp second).1 |> Finset.mem_singleton.mp
    exact distinct (firstEq.symm.trans secondEq)
  have fiberCard : fibers.card = ∑ a : α, (badSecond a).card := by
    unfold fibers
    rw [Finset.card_biUnion disjointFibers]
    simp
  have eventSubset : badPairs badFirst badSecond ⊆
      badFirst.product (Finset.univ : Finset β) ∪ fibers := by
    intro pair member
    rcases (Finset.mem_filter.mp member).2 with first | second
    · exact Finset.mem_union.mpr (Or.inl (Finset.mem_product.mpr ⟨first, Finset.mem_univ _⟩))
    · apply Finset.mem_union.mpr
      right
      apply Finset.mem_biUnion.mpr
      exact ⟨pair.1, Finset.mem_univ _, Finset.mem_product.mpr
        ⟨Finset.mem_singleton.mpr rfl, second⟩⟩
  have eventCard : (badPairs badFirst badSecond).card ≤
      badFirst.card * Fintype.card β + ∑ a : α, (badSecond a).card := by
    calc
      (badPairs badFirst badSecond).card ≤
          (badFirst.product (Finset.univ : Finset β) ∪ fibers).card :=
        Finset.card_le_card eventSubset
      _ ≤ (badFirst.product (Finset.univ : Finset β)).card + fibers.card :=
        Finset.card_union_le _ _
      _ = badFirst.card * Fintype.card β + ∑ a : α, (badSecond a).card := by
        simp [fiberCard]
  have firstAllocation :
      (badFirst.card * Fintype.card β) * 2 ^ 129 ≤
        Fintype.card α * Fintype.card β := by
    calc
      (badFirst.card * Fintype.card β) * 2 ^ 129 =
          (badFirst.card * 2 ^ 129) * Fintype.card β := by ac_rfl
      _ ≤ Fintype.card α * Fintype.card β :=
        Nat.mul_le_mul_right _ firstBound
  have secondAllocation :
      (∑ a : α, (badSecond a).card) * 2 ^ 129 ≤
        Fintype.card α * Fintype.card β := by
    rw [Finset.sum_mul]
    calc
      (∑ a : α, (badSecond a).card * 2 ^ 129) ≤
          ∑ _a : α, Fintype.card β :=
        Finset.sum_le_sum (fun a _ => secondBound a)
      _ = Fintype.card α * Fintype.card β := by simp
  have powStep : (2 : Nat) ^ 129 = 2 * 2 ^ 128 := by
    norm_num
  have twiceBudget :
      2 * ((badPairs badFirst badSecond).card * 2 ^ 128) ≤
        2 * (Fintype.card α * Fintype.card β) := by
    calc
      2 * ((badPairs badFirst badSecond).card * 2 ^ 128) =
          (badPairs badFirst badSecond).card * 2 ^ 129 := by
        rw [powStep]
        ac_rfl
      _ ≤ (badFirst.card * Fintype.card β +
          ∑ a : α, (badSecond a).card) * 2 ^ 129 :=
        Nat.mul_le_mul_right _ eventCard
      _ = (badFirst.card * Fintype.card β) * 2 ^ 129 +
          (∑ a : α, (badSecond a).card) * 2 ^ 129 := by
        rw [Nat.add_mul]
      _ ≤ Fintype.card α * Fintype.card β +
          Fintype.card α * Fintype.card β :=
        Nat.add_le_add firstAllocation secondAllocation
      _ = 2 * (Fintype.card α * Fintype.card β) := by omega
  have cancelTwo (x y : Nat) (h : 2 * x ≤ 2 * y) : x ≤ y := by omega
  exact cancelTwo _ _ twiceBudget

/-- The controller allocation is needed only on first-source outcomes for
    which a usable factor was found. -/
theorem bad_pairs_good_fibers_count_128 {α β : Type*} [Fintype α] [Fintype β]
    (badFirst : Finset α) (badSecond : α → Finset β)
    (firstBound : badFirst.card * 2 ^ 129 ≤ Fintype.card α)
    (secondBound : ∀ a, a ∉ badFirst →
      (badSecond a).card * 2 ^ 129 ≤ Fintype.card β) :
    (badPairs badFirst badSecond).card * 2 ^ 128 ≤
      Fintype.card α * Fintype.card β := by
  classical
  let goodOnly : α → Finset β := fun a =>
    if a ∈ badFirst then ∅ else badSecond a
  have sameEvent : badPairs badFirst badSecond = badPairs badFirst goodOnly := by
    ext pair
    simp only [badPairs, Finset.mem_filter, Finset.mem_univ, true_and]
    by_cases h : pair.1 ∈ badFirst <;> simp [goodOnly, h]
  rw [sameEvent]
  apply bad_pairs_count_128 badFirst goodOnly firstBound
  intro a
  by_cases h : a ∈ badFirst
  · simp [goodOnly, h]
  · simpa [goodOnly, h] using secondBound a h

end Cryptopals.PaddingJointSource48
