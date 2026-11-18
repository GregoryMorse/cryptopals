import FiniteBlockProgress
import Mathlib.Data.Nat.Log
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! A finite step cap for progress with a positive conditional chance of a
strict decrease. The comparison uses integer powers and finite counts. -/
namespace Cryptopals.FiniteRationalProgress

open FiniteStoppedWindow FinitePrefixBudget FinitePrefixProductBudget FiniteBlockProgress

variable {α : Type*} {total : Nat}

/-- One group long enough to halve the bound for a streak of stalls. -/
def halvingSteps (scale stall : Nat) : Nat :=
  stall / (scale - stall) + 1

def blockSteps (scale stall bits : Nat) : Nat :=
  halvingSteps scale stall * bits

/-- A block for each unit of initial rank, with a ceiling-log allowance
for their union. -/
def workSteps (rank scale stall targetBits : Nat) : Nat :=
  rank * blockSteps scale stall (targetBits + Nat.clog 2 rank)

private theorem power_linear (base gap n : Nat) :
    base ^ (n + 1) + (n + 1) * gap * base ^ n ≤ (base + gap) ^ (n + 1) := by
  induction n with
  | zero => simp
  | succ n ih =>
    let prior := base ^ (n + 1) + (n + 1) * gap * base ^ n
    calc
      _ = prior * base + base ^ (n + 1) * gap := by
        simp only [prior, Nat.pow_succ base (n + 1), Nat.pow_succ base n]
        ring
      _ ≤ prior * base + prior * gap :=
        Nat.add_le_add_left (Nat.mul_le_mul_right gap (Nat.le_add_right _ _)) _
      _ = prior * (base + gap) := (Nat.mul_add ..).symm
      _ ≤ _ := by
        rw [Nat.pow_succ (base + gap) (n + 1)]
        exact Nat.mul_le_mul_right _ ih

theorem half_power_bound (scale stall : Nat) (positiveProgress : stall < scale) :
    2 * stall ^ halvingSteps scale stall ≤ scale ^ halvingSteps scale stall := by
  let gap := scale - stall
  let q := stall / gap
  have gapPositive : 0 < gap := Nat.sub_pos_of_lt positiveProgress
  have scaleEq : stall + gap = scale := Nat.add_sub_of_le positiveProgress.le
  have covered : stall ≤ (q + 1) * gap := by
    rw [Nat.add_mul, Nat.one_mul]
    have division : stall % gap + q * gap = stall := Nat.mod_add_div' stall gap
    have remainder : stall % gap < gap := Nat.mod_lt stall gapPositive
    omega
  have lower := power_linear stall gap q
  rw [scaleEq] at lower
  change 2 * stall ^ (q + 1) ≤ scale ^ (q + 1)
  calc
    _ ≤ stall ^ (q + 1) + (q + 1) * gap * stall ^ q := by
      rw [two_mul]
      apply Nat.add_le_add_left
      rw [Nat.pow_succ, Nat.mul_comm (stall ^ q) stall]
      exact Nat.mul_le_mul_right _ covered
    _ ≤ _ := lower

theorem block_power_bound (scale stall bits : Nat) (positiveProgress : stall < scale) :
    (2 : Nat) ^ bits * stall ^ blockSteps scale stall bits ≤ scale ^ blockSteps scale stall bits := by
  have powered := Nat.pow_le_pow_left (half_power_bound scale stall positiveProgress) bits
  simpa only [blockSteps, mul_pow, Nat.pow_mul] using powered

theorem block_allocation (blocks targetBits : Nat) :
    (2 : Nat) ^ targetBits * blocks ≤ 2 ^ (targetBits + Nat.clog 2 blocks) := by
  rw [Nat.pow_add]
  exact Nat.mul_le_mul_left _ (Nat.le_pow_clog (by decide) blocks)

theorem prefix_stall_block_bound [Finite α] [Nonempty α] {States : Nat → Type*} [∀ i, Fintype (States i)]
    (rules : (i : Nat) → Rule α total (States i)) (history : (i : Nat) → States i → Prop)
    (test : (i : Nat) → (state : States i) → Words α ((rules i).width state) → Prop)
    (scale stall bits : Nat) (positiveProgress : stall < scale)
    (advance : ∀ i < blockSteps scale stall bits, ∀ w,
      history (i + 1) ((rules (i + 1)).read w) ↔
        history i ((rules i).read w) ∧ (rules i).event (test i) w)
    (localBound : ∀ i < blockSteps scale stall bits, ∀ state, history i state →
      scale * count (test i state) ≤ stall * Nat.card α ^ (rules i).width state) :
    (2 : Nat) ^ bits *
      count (fun w => history (blockSteps scale stall bits) ((rules (blockSteps scale stall bits)).read w)) ≤
        Nat.card (Words α total) := by
  let width := blockSteps scale stall bits
  let initialCount := count (fun w => history 0 ((rules 0).read w))
  let finalCount := count (fun w => history width ((rules width).read w))
  have joint : scale ^ width * finalCount ≤ stall ^ width * initialCount := by
    simpa only [Finset.prod_const, Finset.card_range] using
      prefix_product_budget rules history test (fun _ => scale) (fun _ => stall) width advance localBound
  have blockBound : (2 : Nat) ^ bits * stall ^ width ≤ scale ^ width :=
    block_power_bound scale stall bits positiveProgress
  have positive : 0 < scale ^ width := pow_pos (Nat.zero_lt_of_lt positiveProgress) _
  change (2 : Nat) ^ bits * finalCount ≤ Nat.card (Words α total)
  apply le_of_mul_le_mul_right _ positive
  calc
    _ = 2 ^ bits * (scale ^ width * finalCount) := by ac_rfl
    _ ≤ 2 ^ bits * (stall ^ width * initialCount) := Nat.mul_le_mul_left _ joint
    _ = (2 ^ bits * stall ^ width) * initialCount := (Nat.mul_assoc ..).symm
    _ ≤ scale ^ width * initialCount := Nat.mul_le_mul_right _ blockBound
    _ ≤ scale ^ width * Nat.card (Words α total) :=
      Nat.mul_le_mul_left _ (Nat.card_le_card_of_injective (fun w => w.val) Subtype.val_injective)
    _ = _ := Nat.mul_comm ..

theorem prefix_rational_work_bound [Finite α] [Nonempty α]
    (rank : Words α total → Nat → Nat) (blocks scale stall targetBits : Nat)
    {States : Fin blocks → Nat → Type*} [∀ index i, Fintype (States index i)]
    (rules : (index : Fin blocks) → (i : Nat) → Rule α total (States index i))
    (history : (index : Fin blocks) → (i : Nat) → States index i → Prop)
    (test : (index : Fin blocks) → (i : Nat) → (state : States index i) →
      Words α ((rules index i).width state) → Prop)
    (positiveProgress : stall < scale) (initial : ∀ w, rank w 0 ≤ blocks)
    (nonincreasing : ∀ w, Antitone (rank w))
    (advance : let width := blockSteps scale stall (targetBits + Nat.clog 2 blocks)
      ∀ index i, i < width → ∀ w,
        history index (i + 1) ((rules index (i + 1)).read w) ↔
          history index i ((rules index i).read w) ∧ (rules index i).event (test index i) w)
    (ends : let width := blockSteps scale stall (targetBits + Nat.clog 2 blocks)
      ∀ index w, history index width ((rules index width).read w) ↔
        BlockStalls rank width index.val w)
    (localBound : let width := blockSteps scale stall (targetBits + Nat.clog 2 blocks)
      ∀ index i, i < width → ∀ state, history index i state →
        scale * count (test index i state) ≤ stall * Nat.card α ^ (rules index i).width state) :
    (2 : Nat) ^ targetBits * count (fun w => 0 < rank w (workSteps blocks scale stall targetBits)) ≤
      Nat.card (Words α total) := by
  let bits := targetBits + Nat.clog 2 blocks
  let width := blockSteps scale stall bits
  change (2 : Nat) ^ targetBits * count (fun w => 0 < rank w (blocks * width)) ≤ _
  refine terminal_power_bound rank blocks width bits targetBits initial nonincreasing ?_
    (block_allocation blocks targetBits)
  intro index
  have streak := prefix_stall_block_bound (rules index) (history index) (test index) scale stall bits
    positiveProgress (advance index) (localBound index)
  have exactEnd : count (fun w => history index width ((rules index width).read w)) =
      count (BlockStalls rank width index.val) :=
    Nat.card_congr (Equiv.subtypeEquivRight (ends index))
  change (2 : Nat) ^ bits * count (fun w => history index width ((rules index width).read w)) ≤
    Nat.card (Words α total) at streak
  rwa [exactEnd] at streak

end Cryptopals.FiniteRationalProgress
