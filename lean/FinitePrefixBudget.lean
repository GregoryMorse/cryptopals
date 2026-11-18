import FiniteStoppedWindow
import Mathlib.Algebra.Order.BigOperators.Group.Finset
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false

/-! Finite counts for windows and tests determined by a prefix. -/
namespace Cryptopals.FinitePrefixBudget

open FiniteStoppedWindow
open scoped BigOperators

noncomputable def count {Ω : Type*} (event : Ω → Prop) : Nat :=
  Nat.card {ω // event ω}

structure Rule (α : Type*) (total : Nat) (State : Type*) where
  read : Words α total → State
  start : State → Nat
  width : State → Nat
  fits : ∀ state, start state + width state ≤ total
  determined : ∀ before after,
    (∀ i : Fin total, i.val < start (read before) → after i = before i) →
    read after = read before

variable {α State : Type*} {total : Nat}

def Rule.block (rule : Rule α total State) (state : State) (words : Words α total) :
    Words α (rule.width state) :=
  window words (rule.start state) (rule.fits state)

def Rule.event (rule : Rule α total State) (test : (state : State) → Words α (rule.width state) → Prop)
    (words : Words α total) : Prop :=
  test (rule.read words) (rule.block (rule.read words) words)

private def atState (rule : Rule α total State) (state : State) :
    PrefixRule α total (rule.width state) where
  start _ := rule.start state
  fits _ := rule.fits state
  history words := rule.read words = state
  determined before after same := by
    refine ⟨rfl, ?_⟩
    constructor
    · intro observed
      have reverse : rule.read before = rule.read after :=
        rule.determined after before fun i early => (same i (by rwa [observed] at early)).symm
      exact reverse.trans observed
    · intro observed
      have forward : rule.read after = rule.read before :=
        rule.determined before after fun i early => same i (by rwa [observed] at early)
      exact forward.trans observed

theorem state_count (rule : Rule α total State)
    (test : (state : State) → Words α (rule.width state) → Prop) (state : State) :
    count (fun words => rule.read words = state ∧ rule.event test words) * Nat.card α ^ rule.width state =
      count (fun words => rule.read words = state) * count (test state) := by
  have same (words : Words α total) :
      (rule.read words = state ∧ rule.event test words) ↔
        ((atState rule state).history words ∧ test state (observed (atState rule state) words)) := by
    change (_ ∧ _) ↔ (rule.read words = state ∧ test state (rule.block state words))
    constructor
    · rintro ⟨h, accepted⟩
      subst state
      exact ⟨rfl, accepted⟩
    · rintro ⟨h, accepted⟩
      subst state
      exact ⟨rfl, accepted⟩
  have equalCounts :=
    Nat.card_congr (Equiv.subtypeEquivRight same)
  unfold count
  rw [equalCounts]
  exact stopped_window_count (atState rule state) (test state)

theorem count_by_value {Ω : Type*} [Finite Ω] [Fintype State] (read : Ω → State) (event : Ω → Prop) :
    count event = ∑ state, count (fun ω => read ω = state ∧ event ω) := by
  unfold count
  rw [← Nat.card_sigma]
  calc
    _ = Nat.card (Σ state : State, {ω : {ω // event ω} // read ω.val = state}) :=
      Nat.card_congr (Equiv.sigmaFiberEquiv (fun ω : {ω // event ω} => read ω.val)).symm
    _ = _ := Nat.card_congr (Equiv.sigmaCongrRight fun _ =>
      { toFun := fun ω => ⟨ω.val.val, ω.property, ω.val.property⟩
        invFun := fun ω => ⟨⟨ω.val, ω.property.2⟩, ω.property.1⟩
        left_inv := fun _ => rfl
        right_inv := fun _ => rfl })

theorem weighted_budget [Finite α] [Nonempty α] [Fintype State] (rule : Rule α total State)
    (test : (state : State) → Words α (rule.width state) → Prop) (scale : Nat) (budget : State → Nat)
    (localBound : ∀ state, scale * count (test state) ≤ budget state * Nat.card α ^ rule.width state) :
    scale * count (rule.event test) ≤ ∑ state, budget state * count (fun w => rule.read w = state) := by
  rw [count_by_value rule.read, Finset.mul_sum]
  apply Finset.sum_le_sum
  intro state _
  have positive : 0 < Nat.card α ^ rule.width state := pow_pos Nat.card_pos _
  apply le_of_mul_le_mul_right _ positive
  calc
    _ = count (fun words => rule.read words = state) * (scale * count (test state)) := by
      rw [mul_assoc, state_count rule test state]
      ac_rfl
    _ ≤ count (fun words => rule.read words = state) * (budget state * Nat.card α ^ rule.width state) :=
      Nat.mul_le_mul_left _ (localBound state)
    _ = _ := by ac_rfl

theorem uniform_budget [Finite α] [Nonempty α] [Fintype State] (rule : Rule α total State)
    (test : (state : State) → Words α (rule.width state) → Prop) (scale budget : Nat)
    (localBound : ∀ state, scale * count (test state) ≤ budget * Nat.card α ^ rule.width state) :
    scale * count (rule.event test) ≤ budget * Nat.card (Words α total) := by
  have totalCount : (∑ state, count (fun w => rule.read w = state)) = Nat.card (Words α total) := by
    have partition := count_by_value rule.read (fun _ => True)
    simpa only [and_true, count, Nat.card_congr (Equiv.subtypeUnivEquiv fun _ => trivial)] using partition.symm
  have bound := weighted_budget rule test scale (fun _ => budget) localBound
  rwa [← Finset.mul_sum, totalCount] at bound

theorem union_count_le {Ω I : Type*} [Finite Ω] [Fintype I] (event : I → Ω → Prop) :
    count (fun ω => ∃ i, event i ω) ≤ ∑ i, count (event i) := by
  classical
  change Nat.card {ω // ∃ i, event i ω} ≤ ∑ i, Nat.card {ω // event i ω}
  rw [← Nat.card_sigma (β := fun i => {ω // event i ω})]
  let _ (i : I) : Fintype (Subtype (event i)) := Fintype.ofFinite _
  apply Nat.card_le_card_of_injective
    (fun (w : {ω // ∃ i, event i ω}) => ⟨w.2.choose, w.1, w.2.choose_spec⟩)
  intro a b h
  exact Subtype.ext (congrArg (fun x : Σ i, {ω // event i ω} => x.2.1) h)

theorem prefix_union_budget {I : Type*} [Fintype I] [Finite α] [Nonempty α]
    {States : I → Type*} [∀ i, Fintype (States i)] (rule : (i : I) → Rule α total (States i))
    (test : (i : I) → (state : States i) → Words α ((rule i).width state) → Prop)
    (scale : Nat) (budget : I → Nat)
    (localBound : ∀ i state, scale * count (test i state) ≤ budget i * Nat.card α ^ (rule i).width state) :
    scale * count (fun w => ∃ i, (rule i).event (test i) w) ≤
      (∑ i, budget i) * Nat.card (Words α total) := by
  calc
    _ ≤ scale * ∑ i, count ((rule i).event (test i)) :=
      Nat.mul_le_mul_left _ (union_count_le fun i => (rule i).event (test i))
    _ = ∑ i, scale * count ((rule i).event (test i)) := Finset.mul_sum ..
    _ ≤ ∑ i, budget i * Nat.card (Words α total) :=
      Finset.sum_le_sum fun i _ => uniform_budget (rule i) (test i) scale (budget i) (localBound i)
    _ = _ := (Finset.sum_mul ..).symm

theorem prefix_union_power_bound {I : Type*} [Fintype I] [Finite α] [Nonempty α]
    {States : I → Type*} [∀ i, Fintype (States i)] (rule : (i : I) → Rule α total (States i))
    (test : (i : I) → (state : States i) → Words α ((rule i).width state) → Prop)
    (scale bits : Nat) (budget : I → Nat) (positive : 0 < scale)
    (localBound : ∀ i state, scale * count (test i state) ≤ budget i * Nat.card α ^ (rule i).width state)
    (allocated : (2 : Nat) ^ bits * (∑ i, budget i) ≤ scale) :
    (2 : Nat) ^ bits * count (fun w => ∃ i, (rule i).event (test i) w) ≤ Nat.card (Words α total) := by
  apply le_of_mul_le_mul_right _ positive
  calc
    _ = 2 ^ bits * (scale * count (fun w => ∃ i, (rule i).event (test i) w)) := by ac_rfl
    _ ≤ 2 ^ bits * ((∑ i, budget i) * Nat.card (Words α total)) :=
      Nat.mul_le_mul_left _ (prefix_union_budget rule test scale budget localBound)
    _ = (2 ^ bits * (∑ i, budget i)) * Nat.card (Words α total) := (Nat.mul_assoc ..).symm
    _ ≤ scale * Nat.card (Words α total) := Nat.mul_le_mul_right _ allocated
    _ = _ := Nat.mul_comm ..

end Cryptopals.FinitePrefixBudget
