import FinitePrefixBudget

set_option autoImplicit false

/-! Multiplicative count bounds for a finite sequence of prefix-dependent
tests. A history can restrict the local bound to its own states. -/
namespace Cryptopals.FinitePrefixProductBudget

open FiniteStoppedWindow FinitePrefixBudget
open scoped BigOperators

variable {α State : Type*} {total : Nat}

private theorem count_congr {Ω : Type*} {left right : Ω → Prop} (same : ∀ w, left w ↔ right w) :
    count left = count right :=
  Nat.card_congr (Equiv.subtypeEquivRight same)

private theorem count_empty {Ω : Type*} (event : Ω → Prop) (empty : ∀ w, ¬event w) : count event = 0 := by
  let : IsEmpty {w // event w} := ⟨fun sample => empty sample.val sample.property⟩
  simp [count]

theorem history_budget [Finite α] [Nonempty α] [Fintype State] (rule : Rule α total State)
    (history : State → Prop) (test : (state : State) → Words α (rule.width state) → Prop)
    (scale budget : Nat)
    (localBound : ∀ state, history state → scale * count (test state) ≤ budget * Nat.card α ^ rule.width state) :
    scale * count (fun words => history (rule.read words) ∧ rule.event test words) ≤
      budget * count (fun words => history (rule.read words)) := by
  classical
  let restricted (state : State) (block : Words α (rule.width state)) := history state ∧ test state block
  let allocation (state : State) := if history state then budget else 0
  have localRestricted (state : State) :
      scale * count (restricted state) ≤ allocation state * Nat.card α ^ rule.width state := by
    by_cases included : history state
    · simpa [restricted, allocation, included] using localBound state included
    · have empty : count (restricted state) = 0 :=
        count_empty _ fun _ accepted => included accepted.1
      simp [empty, allocation, included]
  calc
    _ ≤ ∑ state, allocation state * count (fun w => rule.read w = state) :=
      weighted_budget rule restricted scale allocation localRestricted
    _ = _ := by
      rw [count_by_value rule.read, Finset.mul_sum]
      apply Finset.sum_congr rfl
      intro state _
      by_cases included : history state
      · have sameCount : count (fun w => rule.read w = state ∧ history (rule.read w)) =
            count (fun w => rule.read w = state) := by
          apply count_congr
          intro words
          exact ⟨And.left, fun reached => ⟨reached, reached.symm ▸ included⟩⟩
        simp [allocation, included, sameCount]
      · have empty : count (fun w => rule.read w = state ∧ history (rule.read w)) = 0 :=
          count_empty _ fun _ accepted => included (accepted.1 ▸ accepted.2)
        simp [allocation, included, empty]

theorem iterated_product_bound (mass scale budget : Nat → Nat) (steps : Nat)
    (step : ∀ i < steps, scale i * mass (i + 1) ≤ budget i * mass i) :
    (∏ i ∈ Finset.range steps, scale i) * mass steps ≤
      (∏ i ∈ Finset.range steps, budget i) * mass 0 := by
  induction steps with
  | zero => simp
  | succ steps ih =>
    rw [Finset.prod_range_succ, Finset.prod_range_succ]
    have previous := ih (fun i before => step i (before.trans (Nat.lt_succ_self _)))
    calc
      _ = (∏ i ∈ Finset.range steps, scale i) * (scale steps * mass (steps + 1)) := by ac_rfl
      _ ≤ (∏ i ∈ Finset.range steps, scale i) * (budget steps * mass steps) :=
        Nat.mul_le_mul_left _ (step steps (Nat.lt_succ_self _))
      _ = budget steps * ((∏ i ∈ Finset.range steps, scale i) * mass steps) := by ac_rfl
      _ ≤ budget steps * ((∏ i ∈ Finset.range steps, budget i) * mass 0) :=
        Nat.mul_le_mul_left _ previous
      _ = _ := by ac_rfl

theorem prefix_product_budget [Finite α] [Nonempty α] {States : Nat → Type*} [∀ i, Fintype (States i)]
    (rules : (i : Nat) → Rule α total (States i))
    (history : (i : Nat) → States i → Prop)
    (test : (i : Nat) → (state : States i) → Words α ((rules i).width state) → Prop)
    (scale budget : Nat → Nat) (steps : Nat)
    (advance : ∀ i < steps, ∀ words,
      history (i + 1) ((rules (i + 1)).read words) ↔
        history i ((rules i).read words) ∧ (rules i).event (test i) words)
    (localBound : ∀ i < steps, ∀ state, history i state →
      scale i * count (test i state) ≤ budget i * Nat.card α ^ (rules i).width state) :
    (∏ i ∈ Finset.range steps, scale i) * count (fun words => history steps ((rules steps).read words)) ≤
      (∏ i ∈ Finset.range steps, budget i) * count (fun words => history 0 ((rules 0).read words)) := by
  refine iterated_product_bound (fun i => count (fun words => history i ((rules i).read words)))
    scale budget steps ?_
  intro i within
  rw [count_congr (advance i within)]
  exact history_budget (rules i) (history i) (test i) (scale i) (budget i) (localBound i within)

theorem prefix_streak_power_bound [Finite α] [Nonempty α] {States : Nat → Type*} [∀ i, Fintype (States i)]
    (rules : (i : Nat) → Rule α total (States i))
    (history : (i : Nat) → States i → Prop)
    (test : (i : Nat) → (state : States i) → Words α ((rules i).width state) → Prop)
    (bits steps : Nat)
    (advance : ∀ i < steps, ∀ words,
      history (i + 1) ((rules (i + 1)).read words) ↔
        history i ((rules i).read words) ∧ (rules i).event (test i) words)
    (localBound : ∀ i < steps, ∀ state, history i state →
      (2 : Nat) ^ bits * count (test i state) ≤ Nat.card α ^ (rules i).width state) :
    (2 : Nat) ^ (bits * steps) * count (fun words => history steps ((rules steps).read words)) ≤
      count (fun words => history 0 ((rules 0).read words)) := by
  have bound := prefix_product_budget rules history test (fun _ => 2 ^ bits) (fun _ => 1) steps advance
    (fun i within state included => by simpa only [one_mul] using localBound i within state included)
  simpa only [Finset.prod_const, Finset.card_range, ← Nat.pow_mul, one_pow, one_mul] using bound

end Cryptopals.FinitePrefixProductBudget
