import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Data.Finset.Card

set_option autoImplicit false

/-! Exact finite optimization over input-dependent choices.
    A choice may even depend on additional randomness correlated with the input.
    Only the marginal law of the input is specified. -/
namespace Cryptopals.FiniteCommonFailure

variable {α β Ω : Type*}

noncomputable def common (population : Finset α) (fails : α → β → Prop) : Finset α := by
  classical
  exact population.filter fun x => ∀ b, fails x b

noncomputable def selected (population : Finset α) (fails : α → β → Prop)
    (choice : α → β) : Finset α := by
  classical
  exact population.filter fun x => fails x (choice x)

theorem mem_common {population : Finset α} {fails : α → β → Prop} {x : α} :
    x ∈ common population fails ↔ x ∈ population ∧ ∀ b, fails x b := by
  classical
  exact Finset.mem_filter

theorem mem_selected {population : Finset α} {fails : α → β → Prop}
    {choice : α → β} {x : α} :
    x ∈ selected population fails choice ↔ x ∈ population ∧ fails x (choice x) := by
  classical
  exact Finset.mem_filter

theorem common_subset (population : Finset α) (fails : α → β → Prop) (choice : α → β) :
    common population fails ⊆ selected population fails choice := by
  intro x hx
  obtain ⟨inside, all⟩ := mem_common.mp hx
  exact mem_selected.mpr ⟨inside, all _⟩

/-- This is an existence result about events, with no computational assumption. -/
theorem attainable [Nonempty β] (population : Finset α) (fails : α → β → Prop) :
    ∃ choice, selected population fails choice = common population fails := by
  classical
  have pointwise (x : α) : ∃ b, fails x b → ∀ c, fails x c := by
    by_cases h : ∀ c, fails x c
    · exact ⟨Classical.arbitrary β, fun _ => h⟩
    obtain ⟨b, bad⟩ := not_forall.mp h
    exact ⟨b, fun yes => (bad yes).elim⟩
  choose choice law using pointwise
  refine ⟨choice, Finset.Subset.antisymm ?_ (common_subset _ _ _)⟩
  intro x hx
  obtain ⟨inside, hit⟩ := mem_selected.mp hx
  exact mem_common.mpr ⟨inside, law x hit⟩

theorem exact_threshold [Nonempty β] (population : Finset α) (fails : α → β → Prop)
    (scale : Nat) :
    (∃ choice, (selected population fails choice).card * scale ≤ population.card) ↔
      (common population fails).card * scale ≤ population.card := by
  constructor
  · rintro ⟨choice, bound⟩
    exact le_trans (Nat.mul_le_mul_right _ (Finset.card_le_card
      (common_subset population fails choice))) bound
  · intro bound
    obtain ⟨choice, eq⟩ := attainable population fails
    exact ⟨choice, eq.symm ▸ bound⟩

/-- Count a different set of witnesses in every fibre. The witnesses
    need not be represented by an enumeration of the Cartesian product. -/
theorem fibre_lower {ι : Type*} [Fintype ι] [DecidableEq ι] (event : Finset α)
    (key : α → ι) (members : ι → Finset β) (place : ι → β → α) (n : Nat)
    (many : ∀ i, n ≤ (members i).card)
    (inj : ∀ i, Function.Injective (place i))
    (index : ∀ i j, key (place i j) = i)
    (inside : ∀ i, ∀ j ∈ members i, place i j ∈ event) :
    Fintype.card ι * n ≤ event.card := by
  classical
  have per (i : ι) : n ≤ (event.filter (fun x => key x = i)).card := by
    have sub : (members i).image (place i) ⊆ event.filter (fun x => key x = i) := by
      refine Finset.image_subset_iff.mpr fun j hj => ?_
      exact Finset.mem_filter.mpr ⟨inside i j hj, index i j⟩
    have bound := Finset.card_le_card sub
    rw [Finset.card_image_of_injective _ (inj i)] at bound
    exact (many i).trans bound
  have total := Finset.sum_le_sum (s := Finset.univ) (fun i _ => per i)
  rw [Finset.sum_card_fiberwise_eq_card_filter event Finset.univ key] at total
  simpa only [Finset.sum_const, Finset.card_univ, Nat.nsmul_eq_mul, Finset.mem_univ,
    Finset.filter_true] using total

theorem common_fibre_lower {γ ι : Type*} [Fintype α] [Fintype ι] [DecidableEq ι]
    (fails : α → γ → Prop) (key : α → ι) (members : ι → Finset β)
    (place : ι → β → α) (n : Nat)
    (many : ∀ i, n ≤ (members i).card)
    (inj : ∀ i, Function.Injective (place i))
    (index : ∀ i j, key (place i j) = i)
    (forced : ∀ i, ∀ j ∈ members i, ∀ c, fails (place i j) c) :
    Fintype.card ι * n ≤ (common Finset.univ fails).card :=
  fibre_lower _ key members place n many inj index
    (fun i j h => mem_common.mpr ⟨Finset.mem_univ _, forced i j h⟩)

/-- All fibres have the same proportion. Integer counts avoid division by zero. -/
structure UniformMarginal [DecidableEq α] (samples : Finset Ω) (population : Finset α)
    (input : Ω → α) : Prop where
  positive : 0 < samples.card
  supported : ∀ ω ∈ samples, input ω ∈ population
  balanced : ∀ x ∈ population,
    (samples.filter (fun ω => input ω = x)).card * population.card = samples.card

theorem preimage_count [DecidableEq α] {samples : Finset Ω} {population : Finset α}
    {input : Ω → α} (law : UniformMarginal samples population input)
    (event : Finset α) (inside : event ⊆ population) :
    (samples.filter (fun ω => input ω ∈ event)).card * population.card =
      event.card * samples.card := by
  rw [← Finset.sum_card_fiberwise_eq_card_filter, Finset.sum_mul]
  calc
    _ = ∑ _x ∈ event, samples.card :=
      Finset.sum_congr rfl fun x hx => law.balanced x (inside hx)
    _ = _ := by simp

/-- The probability floor applies to arbitrary schedules on one input,
    including an empty schedule and schedules that depend on the input. -/
theorem repeated_lower [DecidableEq α] {samples : Finset Ω} {population : Finset α}
    {input : Ω → α} (law : UniformMarginal samples population input)
    (fails : α → β → Prop) (schedule : Ω → List β) (scale : Nat)
    (lower : population.card < (common population fails).card * scale) :
    samples.card < (selected samples (fun ω (choices : List β) =>
      ∀ b ∈ choices, fails (input ω) b) schedule).card * scale := by
  let event := common population fails
  have inside : event ⊆ population := fun _ hx => (mem_common.mp hx).1
  have count := preimage_count law event inside
  have included : samples.filter (fun ω => input ω ∈ event) ⊆
      selected samples (fun ω (choices : List β) => ∀ b ∈ choices, fails (input ω) b)
        schedule := by
    intro ω hω
    obtain ⟨member, all⟩ := Finset.mem_filter.mp hω
    exact mem_selected.mpr ⟨member, fun b _ => (mem_common.mp all).2 b⟩
  apply lt_of_lt_of_le _ (Nat.mul_le_mul_right _ (Finset.card_le_card included))
  apply Nat.lt_of_mul_lt_mul_right (a := population.card)
  rw [Nat.mul_right_comm _ scale, count, Nat.mul_comm samples.card,
    Nat.mul_right_comm _ samples.card]
  exact Nat.mul_lt_mul_of_pos_right lower law.positive

end Cryptopals.FiniteCommonFailure
