import P256CarryFault
import Mathlib.Tactic.Linarith
import Mathlib.Tactic.FieldSimp

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Exact finite counting for independent uniform canonical primitive
operands. No point-operation distribution or recovery hazard is asserted. -/
namespace Cryptopals.P256UniformPairs

open P256CarryFault

def count (size width : Nat) : Nat :=
  ∑ second ∈ Finset.range size, min width (size - second)

theorem initial_indicator_sum (size cutoff : Nat) (within : cutoff ≤ size) :
    (∑ index ∈ Finset.range size, if index < cutoff then (1 : Nat) else 0) = cutoff := by
  have initial : (∑ index ∈ Finset.range cutoff, if index < cutoff then (1 : Nat) else 0) = cutoff := by
    calc
      _ = ∑ _index ∈ Finset.range cutoff, (1 : Nat) := by
        apply Finset.sum_congr rfl
        intro index member
        exact ite_eq_left (Finset.mem_range.mp member)
      _ = cutoff := by simp
  have tail : (∑ index ∈ Finset.Ico cutoff size, if index < cutoff then (1 : Nat) else 0) = 0 := by
    apply Finset.sum_eq_zero
    intro index member
    apply ite_eq_right
    have lower := (Finset.mem_Ico.mp member).1
    omega
  calc
    _ = (∑ index ∈ Finset.range cutoff, if index < cutoff then (1 : Nat) else 0) +
        ∑ index ∈ Finset.Ico cutoff size, if index < cutoff then (1 : Nat) else 0 :=
      (Finset.sum_range_add_sum_Ico _ within).symm
    _ = cutoff := by rw [initial, tail, Nat.add_zero]

theorem count_step (size width : Nat) :
    count size (width + 1) = count size width + (size - width) := by
  unfold count
  calc
    _ = ∑ second ∈ Finset.range size,
        (min width (size - second) + if second < size - width then 1 else 0) := by
      apply Finset.sum_congr rfl
      intro second member
      have below := Finset.mem_range.mp member
      split_ifs <;> omega
    _ = (∑ second ∈ Finset.range size, min width (size - second)) +
        ∑ second ∈ Finset.range size, if second < size - width then 1 else 0 :=
      Finset.sum_add_distrib
    _ = _ := by rw [initial_indicator_sum size (size - width) (Nat.sub_le _ _)]

theorem count_identity (size : Nat) : ∀ width, width ≤ size →
    2 * count size width + width * width = 2 * size * width + width := by
  intro width
  induction width with
  | zero => intro _; simp [count]
  | succ width ih =>
    intro within
    have previous := ih (by omega)
    have subtract : size - width + width = size := Nat.sub_add_cancel (by omega)
    rw [count_step]
    nlinarith

theorem uniform_count_eq : uniformPairTriggerCount = count prime gap := by
  unfold uniformPairTriggerCount count
  apply Finset.sum_congr rfl
  intro second member
  exact triggeringAs_card second (Finset.mem_range.mp member)

theorem uniform_count_identity :
    2 * uniformPairTriggerCount + gap * gap = 2 * prime * gap + gap := by
  calc
    _ = 2 * count prime gap + gap * gap :=
      congrArg (fun value => 2 * value + gap * gap) uniform_count_eq
    _ = _ := count_identity prime gap gap_lt_prime.le

def event : Finset (Sigma (fun _ : Nat => Nat)) :=
  (Finset.range prime).sigma triggeringAs

theorem event_mem (first second : Nat) :
    Sigma.mk second first ∈ event ↔
      first < prime ∧ second < prime ∧ carryTrigger first second := by
  simp only [event, Finset.mem_sigma, Finset.mem_range, mem_triggeringAs_iff]
  tauto

theorem event_card : event.card = uniformPairTriggerCount := by
  exact Finset.card_sigma _ _

theorem total_pairs : Fintype.card (Fin prime × Fin prime) = prime * prime := by simp

theorem count_unique (size width first second : Nat)
    (left : 2 * first + width * width = 2 * size * width + width)
    (right : 2 * second + width * width = 2 * size * width + width) : first = second := by omega

@[irreducible] def certifiedCount : Nat := prime * gap - gap * (gap - 1) / 2

theorem certified_count_identity :
    2 * certifiedCount + gap * gap = 2 * prime * gap + gap := by
  unfold certifiedCount prime gap limbModulus
  decide +kernel

theorem uniform_count_certified : uniformPairTriggerCount = certifiedCount :=
  count_unique prime gap uniformPairTriggerCount certifiedCount uniform_count_identity certified_count_identity

theorem ratio_identity (size width value : Nat) (positive : 0 < size)
    (identity : 2 * value + width * width = 2 * size * width + width) :
    (value : ℚ) / (size : ℚ) ^ 2 = (width : ℚ) / size -
      ((width : ℚ) * ((width : ℚ) - 1)) / (2 * (size : ℚ) ^ 2) := by
  have relation : 2 * (value : ℚ) + (width : ℚ) * width = 2 * (size : ℚ) * width + width := by
    exact_mod_cast identity
  have nonzero : (size : ℚ) ≠ 0 := by exact_mod_cast (Nat.ne_of_gt positive)
  field_simp
  nlinarith

def uniformPairRate : ℚ := (uniformPairTriggerCount : ℚ) / (prime : ℚ) ^ 2

theorem uniform_pair_rate_exact : uniformPairRate = (gap : ℚ) / prime -
    ((gap : ℚ) * ((gap : ℚ) - 1)) / (2 * (prime : ℚ) ^ 2) :=
  ratio_identity prime gap uniformPairTriggerCount prime_pos uniform_count_identity

theorem uniform_pair_count_lower : prime * prime < uniformPairTriggerCount * 2 ^ 33 := by
  have numeric : prime * prime < certifiedCount * 2 ^ 33 := by
    unfold certifiedCount prime gap limbModulus
    decide +kernel
  exact Eq.mpr (congrArg (fun value : Nat => prime * prime < value * 2 ^ 33) uniform_count_certified) numeric

theorem uniform_pair_count_strict_estimate : uniformPairTriggerCount < prime * gap := by
  have numeric : certifiedCount < prime * gap := by
    unfold certifiedCount prime gap limbModulus
    decide +kernel
  exact Eq.mpr (congrArg (fun value : Nat => value < prime * gap) uniform_count_certified) numeric

theorem ratio_bounds (size value : Nat) (positive : 0 < size)
    (lower : size * size < value * 2 ^ 33) (upper : value * 2 ^ 32 < size * size) :
    1 / (2 : ℚ) ^ 33 < (value : ℚ) / (size : ℚ) ^ 2 ∧
      (value : ℚ) / (size : ℚ) ^ 2 < 1 / (2 : ℚ) ^ 32 := by
  have denominator : 0 < (size : ℚ) ^ 2 := sq_pos_of_pos (by exact_mod_cast positive)
  constructor
  · apply (div_lt_div_iff₀ (by norm_num : 0 < (2 : ℚ) ^ 33) denominator).mpr
    simp only [one_mul, pow_two]
    exact_mod_cast lower
  · apply (div_lt_div_iff₀ denominator (by norm_num : 0 < (2 : ℚ) ^ 32)).mpr
    simp only [one_mul, pow_two]
    exact_mod_cast upper

theorem uniform_pair_rate_bounds : 1 / (2 : ℚ) ^ 33 < uniformPairRate ∧
    uniformPairRate < 1 / (2 : ℚ) ^ 32 :=
  ratio_bounds prime uniformPairTriggerCount prime_pos uniform_pair_count_lower
    uniform_pair_trigger_count_lt_two_pow32

end Cryptopals.P256UniformPairs
