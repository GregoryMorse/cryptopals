import Mathlib.Tactic.NormNum
import Mathlib.Order.Interval.Finset.Nat
import Mathlib.Algebra.BigOperators.Intervals
import Mathlib.Algebra.Order.BigOperators.Group.Finset

/-! Paper-level arithmetic model of the Go P-256 carry fault in PARIS256.
    Refinement to Plan9 assembly and point operations remains separate. -/
namespace Cryptopals.P256CarryFault

def limbModulus : Nat := 2 ^ 256

def prime : Nat := 2 ^ 256 - 2 ^ 224 + 2 ^ 192 + 2 ^ 96 - 1

def gap : Nat := limbModulus - prime

theorem prime_pos : 0 < prime := by decide
theorem prime_lt_limb : prime < limbModulus := by decide
theorem gap_formula : gap = 2 ^ 224 - 2 ^ 192 - 2 ^ 96 + 1 := by decide
theorem gap_pos : 0 < gap := by decide
theorem gap_lt_prime : gap < prime := by decide
theorem prime_add_gap : prime + gap = limbModulus := by decide
theorem gap_ratio_bracket :
    gap * 2 ^ 32 < prime ∧ prime < gap * 2 ^ 33 := by decide

def reducedSub (a b : Nat) : Nat :=
  if b ≤ a then a - b else a + prime - b

def carryTrigger (a b : Nat) : Prop :=
  b ≤ a ∧ a - b < gap

def buggySub (a b : Nat) : Nat :=
  if b ≤ a then
    if a - b < gap then a - b + prime else a - b
  else a + prime - b

theorem reduced_sub_lt_prime (a b : Nat) (ha : a < prime) (hb : b < prime) :
    reducedSub a b < prime := by
  unfold reducedSub
  split_ifs with h <;> omega

theorem buggy_sub_noncanonical_iff (a b : Nat)
    (ha : a < prime) (hb : b < prime) :
    prime ≤ buggySub a b ↔ carryTrigger a b := by
  unfold buggySub carryTrigger
  split_ifs with hle hgap <;> omega

theorem buggy_sub_fits_limb (a b : Nat)
    (ha : a < prime) (hb : b < prime) :
    buggySub a b < limbModulus := by
  have hp := prime_add_gap
  unfold buggySub
  split_ifs with hle hgap <;> omega

theorem buggy_sub_eq_reduced_unless_trigger (a b : Nat)
    (clear : ¬carryTrigger a b) :
    buggySub a b = reducedSub a b := by
  unfold buggySub reducedSub carryTrigger at *
  split_ifs with hle hgap <;> omega

theorem triggered_output_is_prime_offset (a b : Nat)
    (trigger : carryTrigger a b) :
    buggySub a b = reducedSub a b + prime := by
  obtain ⟨hle, hgap⟩ := trigger
  simp [buggySub, reducedSub, hle, hgap]

theorem buggy_sub_field_residue (a b : Nat)
    (ha : a < prime) (hb : b < prime) :
    buggySub a b % prime = reducedSub a b := by
  by_cases h : carryTrigger a b
  · rw [triggered_output_is_prime_offset a b h, Nat.add_mod_right,
      Nat.mod_eq_of_lt (reduced_sub_lt_prime a b ha hb)]
  · rw [buggy_sub_eq_reduced_unless_trigger a b h,
      Nat.mod_eq_of_lt (reduced_sub_lt_prime a b ha hb)]

theorem triggered_output_differs (a b : Nat)
    (trigger : carryTrigger a b) :
    buggySub a b ≠ reducedSub a b := by
  rw [triggered_output_is_prime_offset a b trigger]
  have hp := prime_pos
  omega

theorem trigger_at_equal_operands (a : Nat) :
    carryTrigger a a := by
  simp [carryTrigger, gap_pos]

theorem threshold_is_not_triggered :
    ¬carryTrigger gap 0 := by
  simp [carryTrigger]

/-- For a fixed canonical `b`, these are precisely the canonical `a` values
    that trigger the raw-limb defect. -/
def triggeringAs (b : Nat) : Finset Nat :=
  Finset.Ico b (min prime (b + gap))

theorem mem_triggeringAs_iff (a b : Nat) :
    a ∈ triggeringAs b ↔ a < prime ∧ carryTrigger a b := by
  simp only [triggeringAs, Finset.mem_Ico, lt_min_iff, carryTrigger]
  omega

theorem triggeringAs_card (b : Nat) (hb : b < prime) :
    (triggeringAs b).card = min gap (prime - b) := by
  rw [triggeringAs, Nat.card_Ico]
  omega

/-- Number of triggering ordered pairs in the model where both canonical
    operands range independently over the whole field. -/
def uniformPairTriggerCount : Nat :=
  (Finset.range prime).sum (fun b => (triggeringAs b).card)

theorem uniform_pair_trigger_count_le :
    uniformPairTriggerCount ≤ prime * gap := by
  unfold uniformPairTriggerCount
  calc
    (Finset.range prime).sum (fun b => (triggeringAs b).card) ≤
        (Finset.range prime).sum (fun _b => gap) := by
          apply Finset.sum_le_sum
          intro b hb
          rw [triggeringAs_card b (Finset.mem_range.mp hb)]
          exact min_le_left _ _
    _ = prime * gap := by simp

/-- For independent uniform canonical operands, fewer than one in `2^32`
    ordered pairs trigger the fault. This is a count inequality, with no
    distributional claim about operands inside point multiplication. -/
theorem uniform_pair_trigger_count_lt_two_pow32 :
    uniformPairTriggerCount * 2 ^ 32 < prime * prime := by
  calc
    uniformPairTriggerCount * 2 ^ 32 ≤ (prime * gap) * 2 ^ 32 :=
      Nat.mul_le_mul_right _ uniform_pair_trigger_count_le
    _ = prime * (gap * 2 ^ 32) := by rw [mul_assoc]
    _ < prime * prime := by
      exact Nat.mul_lt_mul_of_pos_left gap_ratio_bracket.1 prime_pos

end Cryptopals.P256CarryFault
