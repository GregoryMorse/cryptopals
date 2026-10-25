import BoundedTableWalk
import ManualIntegerSquareRoot

set_option autoImplicit false

/-! The constructor's repeated doubling from one computes the least
adequate power of two. Its iteration count is logarithmic, and the search
derives its half-full capacity rather than receiving a capacity certificate. -/
namespace Cryptopals.BoundedTableCapacity

def grow (target capacity : Nat) (positive : 0 < capacity) : Nat × Nat :=
  if more : capacity < target then
    let later := grow target (capacity * 2) (by omega)
    (later.1, later.2 + 1)
  else (capacity, 0)
termination_by target - capacity
decreasing_by exact Nat.nextPowerOfTwo_dec positive more

theorem grow_spec (target capacity : Nat) (positive : 0 < capacity) (fuel : Nat)
    (enough : target ≤ capacity * 2 ^ fuel) :
    target ≤ (grow target capacity positive).1 ∧
      (grow target capacity positive).1 = capacity * 2 ^ (grow target capacity positive).2 ∧
      (grow target capacity positive).2 ≤ fuel ∧
      ∀ earlier < (grow target capacity positive).2, capacity * 2 ^ earlier < target := by
  induction fuel generalizing capacity with
  | zero =>
      have stopped : ¬capacity < target := by simpa only [pow_zero, mul_one] using Nat.not_lt.2 enough
      rw [grow, dite_eq_right stopped]
      exact ⟨by simpa using enough, by simp, by simp, by intro earlier before; omega⟩
  | succ fuel ih =>
      by_cases more : capacity < target
      · have nextEnough : target ≤ (capacity * 2) * 2 ^ fuel := by
          simpa only [pow_succ, Nat.mul_assoc, Nat.mul_comm, Nat.mul_left_comm] using enough
        have next := ih (capacity * 2) (by omega) nextEnough
        rw [grow, dite_eq_left more]
        refine ⟨next.1, ?_, by dsimp only; omega, ?_⟩
        · dsimp only
          rw [next.2.1, pow_succ]
          ac_rfl
        · intro earlier before
          by_cases zero : earlier = 0
          · subst earlier
            simpa only [pow_zero, mul_one] using more
          · obtain ⟨prior, rfl⟩ := Nat.exists_eq_succ_of_ne_zero zero
            have smaller : prior < (grow target (capacity * 2) (by omega)).2 := by dsimp only at before; omega
            have low := next.2.2.2 prior smaller
            simpa only [pow_succ, Nat.mul_assoc, Nat.mul_comm, Nat.mul_left_comm] using low
      · rw [grow, dite_eq_right more]
        exact ⟨by omega, by simp, by simp, by intro earlier before; omega⟩

def constructor (width : Nat) : Nat × Nat := grow (2 * width) 1 (by decide)

theorem constructor_spec (width : Nat) :
    2 * width ≤ (constructor width).1 ∧
      (constructor width).1 = 2 ^ (constructor width).2 ∧
      (constructor width).2 ≤ (2 * width).log2 + 1 ∧
      ∀ earlier < (constructor width).2, 2 ^ earlier < 2 * width := by
  simpa only [constructor, one_mul] using grow_spec (2 * width) 1 (by decide)
    ((2 * width).log2 + 1) (by simpa only [one_mul] using (Nat.lt_log2_self (n := 2 * width)).le)

theorem constructor_eq_next_power (width : Nat) : (constructor width).1 = (2 * width).nextPowerOfTwo := by
  have spec := constructor_spec width
  symm
  apply Nat.nextPowerOfTwo_eq_iff.2
  refine ⟨spec.1, ⟨(constructor width).2, spec.2.1⟩, ?_⟩
  intro bound fits power
  obtain ⟨exponent, rfl⟩ := power
  have steps : (constructor width).2 ≤ exponent := by
    by_contra tooLarge
    have low := spec.2.2.2 exponent (by omega)
    omega
  rw [spec.2.1]
  exact Nat.pow_le_pow_right (by decide) steps

def bits (upper : Nat) : Nat := (constructor (Nat.sqrt upper + 1)).2

theorem configured_fits (upper : Nat) : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits upper := by
  have spec := constructor_spec (Nat.sqrt upper + 1)
  exact spec.1.trans_eq spec.2.1

theorem configured_capacity (upper : Nat) :
    2 ^ bits upper = (2 * (Nat.sqrt upper + 1)).nextPowerOfTwo :=
  (constructor_spec _).2.1.symm.trans (constructor_eq_next_power _)

theorem configured_positive (upper : Nat) : 0 < 2 ^ bits upper := by positivity

theorem source_width (upper : Nat) :
    (Cryptopals.ManualIntegerSquareRoot.manual upper).1 + 1 = Nat.sqrt upper + 1 := by
  rw [Cryptopals.ManualIntegerSquareRoot.manual_exact]

theorem growth_bound (upper : Nat) : bits upper ≤ (2 * (Nat.sqrt upper + 1)).log2 + 1 :=
  (constructor_spec _).2.2.1

theorem capacity_lt_four_width (width : Nat) (positive : 0 < width) :
    (constructor width).1 < 4 * width := by
  have spec := constructor_spec width
  by_cases zero : (constructor width).2 = 0
  · rw [spec.2.1, zero, pow_zero]
    omega
  · obtain ⟨exponent, steps⟩ := Nat.exists_eq_succ_of_ne_zero zero
    have smaller := spec.2.2.2 exponent (by omega)
    rw [spec.2.1, steps, pow_succ]
    omega

theorem full_32_bit_width : Nat.sqrt (2 ^ 32 - 1) + 1 = 65536 := by
  have root : Nat.sqrt (2 ^ 32 - 1) = 65535 := by
    apply Eq.symm
    apply (Nat.eq_sqrt).2
    norm_num
  rw [root]

theorem full_32_bit_constructor : constructor 65536 = (131072, 17) := by
  have cap : (constructor 65536).1 = 131072 := by
    rw [constructor_eq_next_power]
    exact Nat.nextPowerOfTwo_eq_self ⟨17, by decide⟩
  apply Prod.ext cap
  have power := (constructor_spec 65536).2.1.symm.trans cap
  have logs := congrArg Nat.log2 power
  simpa only [Nat.log2_two_pow, show Nat.log2 131072 = 17 by decide] using logs

theorem at_most_32_bit_width (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) : Nat.sqrt upper + 1 ≤ 65536 := by
  have bound := Nat.sqrt_le_sqrt within
  have full := full_32_bit_width
  omega

theorem at_most_32_bit_capacity (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) : 2 ^ bits upper ≤ 131072 := by
  rw [configured_capacity]
  exact Cryptopals.Fault66ProbeWalk.at_most_32_bit_suffix_capacity upper within

theorem at_most_32_bit_growth (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) : bits upper ≤ 17 := by
  have bounded := at_most_32_bit_capacity upper within
  have power : (131072 : Nat) = 2 ^ 17 := by decide
  rw [power] at bounded
  exact (Nat.pow_le_pow_iff_right (by decide : 1 < 2)).1 bounded

end Cryptopals.BoundedTableCapacity
