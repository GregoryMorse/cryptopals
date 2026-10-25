import P256Booth
import P256CarryLimb

set_option autoImplicit false

/-! Fixed-width word shifts and six-bit windows. Machine truncation is
retained before the final mask; shifting by 64 has Go's zero result. -/
namespace Cryptopals.P256WindowArithmetic

open P256CarryLimb

def right (word count : Nat) : Nat := word / 2 ^ count
def left (word count : Nat) : Nat := word * 2 ^ count % radix
def mask6 (word : Nat) : Nat := word % 64

theorem truncate_mask (value : Nat) : mask6 (value % radix) = mask6 value := by
  exact Nat.mod_mod_of_dvd value (by decide : 64 ∣ radix)

theorem right_bound (word count : Nat) (within : word < radix) : right word count < radix :=
  lt_of_le_of_lt (Nat.div_le_self _ _) within

theorem left_bound (word count : Nat) : left word count < radix :=
  Nat.mod_lt _ (by decide)

theorem right_64 (word : Nat) (within : word < radix) : right word 64 = 0 :=
  Nat.div_eq_of_lt within

theorem left_64 (word : Nat) : left word 64 = 0 := by
  simp [left, radix]

theorem mask_bound (value : Nat) : mask6 value < 64 := Nat.mod_lt _ (by decide)

theorem split_power (offset : Nat) (within : offset ≤ 64) :
    radix = 2 ^ offset * 2 ^ (64 - offset) := by
  rw [← pow_add, Nat.add_sub_of_le within]
  rfl

theorem combined_quotient (lo hi offset : Nat) (within : offset ≤ 64) :
    (lo + radix * hi) / 2 ^ offset = lo / 2 ^ offset + hi * 2 ^ (64 - offset) := by
  rw [split_power offset within]
  rw [show lo + 2 ^ offset * 2 ^ (64 - offset) * hi = lo + 2 ^ offset * (hi * 2 ^ (64 - offset)) by ring]
  exact Nat.add_mul_div_left _ _ (by positivity)

def cross (lo hi offset : Nat) : Nat :=
  mask6 ((right lo offset + left hi (64 - offset)) % radix)

theorem cross_exact (lo hi offset : Nat) (within : offset ≤ 64) :
    cross lo hi offset = ((lo + radix * hi) / 2 ^ offset) % 64 := by
  rw [combined_quotient lo hi offset within]
  rw [cross, truncate_mask]
  simp only [mask6, right, left]
  rw [Nat.add_mod, Nat.mod_mod_of_dvd _ (by decide : 64 ∣ radix), ← Nat.add_mod]

theorem low_exact (lo : Nat) : mask6 (left lo 1) = (2 * lo) % 64 := by
  rw [left, truncate_mask]
  simp only [mask6, show lo * 2 ^ 1 = 2 * lo by ring]

end Cryptopals.P256WindowArithmetic
