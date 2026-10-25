import AffineCanonicalCoordinates
import BinaryScalarLoop
import ModularArithmetic

set_option autoImplicit false

/-! The accumulator-style reduced square-and-multiply loop, rather than
an opaque exponentiation primitive. Signed input reduction and every
reached accumulator are explicit. No probabilistic assumption is needed. -/
namespace Cryptopals.ManualModularPower

open Cryptopals.AffineCanonicalCoordinates

def loop (p : Nat) (accumulator base : Int) (exponent : Nat) : Int :=
  if _zero : exponent = 0 then accumulator else
    loop p (if exponent % 2 = 0 then accumulator else accumulator * base % (p : Int))
      (base * base % (p : Int)) (exponent / 2)
termination_by exponent
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero _zero) (by decide)

theorem loop_field (p : Nat) (accumulator base : Int) (exponent : Nat) :
    (loop p accumulator base exponent : ZMod p) = (accumulator : ZMod p) * (base : ZMod p) ^ exponent := by
  induction exponent using Nat.strong_induction_on generalizing accumulator base with
  | h exponent ih =>
      rw [loop]
      split
      next zero => simp [zero]
      next nonzero =>
        rw [ih (exponent / 2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide))]
        have square : ((base : ZMod p) * base) ^ (exponent / 2) =
            (base : ZMod p) ^ (2 * (exponent / 2)) := by rw [← sq, pow_mul]
        split
        next even =>
          simp only [ZMod.intCast_mod, Int.cast_mul]
          rw [square, show 2 * (exponent / 2) = exponent by omega]
        next odd =>
          simp only [ZMod.intCast_mod, Int.cast_mul]
          rw [square, mul_assoc, ← pow_succ']
          rw [show 2 * (exponent / 2) + 1 = exponent by omega]

theorem loop_canonical (p : Nat) (positive : 0 < p) (accumulator base : Int) (exponent : Nat)
    (valid : 0 ≤ accumulator ∧ accumulator < p) :
    0 ≤ loop p accumulator base exponent ∧ loop p accumulator base exponent < p := by
  induction exponent using Nat.strong_induction_on generalizing accumulator base with
  | h exponent ih =>
      rw [loop]
      split
      · exact valid
      next nonzero =>
        apply ih (exponent / 2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide))
        split
        · exact valid
        · have hp : (0 : Int) < p := by exact_mod_cast positive
          exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩

def power (p : Nat) (base : Int) (exponent : Nat) : Nat :=
  (loop p (1 % (p : Int)) (base % (p : Int)) exponent).toNat

variable (p : Nat) [Fact (Nat.Prime p)]

theorem power_canonical (base : Int) (exponent : Nat) : power p base exponent < p := by
  have hp : (0 : Int) < p := by exact_mod_cast (Fact.out : Nat.Prime p).pos
  have initial : 0 ≤ (1 : Int) % p ∧ (1 : Int) % p < p :=
    ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩
  have bounded := loop_canonical p (Fact.out : Nat.Prime p).pos (1 % (p : Int)) (base % (p : Int)) exponent initial
  unfold power
  omega

theorem power_field (base : Int) (exponent : Nat) :
    (power p base exponent : ZMod p) = (base : ZMod p) ^ exponent := by
  have hp : (0 : Int) < p := by exact_mod_cast (Fact.out : Nat.Prime p).pos
  have initial : 0 ≤ (1 : Int) % p ∧ (1 : Int) % p < p :=
    ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ hp⟩
  have bounded := loop_canonical p (Fact.out : Nat.Prime p).pos (1 % (p : Int)) (base % (p : Int)) exponent initial
  have natural : ((loop p (1 % (p : Int)) (base % (p : Int)) exponent).toNat : Int) =
      loop p (1 % (p : Int)) (base % (p : Int)) exponent := Int.toNat_of_nonneg bounded.1
  unfold power
  rw [← Int.cast_natCast, natural, loop_field]
  simp only [ZMod.intCast_mod, Int.cast_one, one_mul]

theorem power_value (base : Int) (exponent : Nat) :
    power p base exponent = ((base : ZMod p) ^ exponent).val := by
  have same := congrArg ZMod.val (power_field p base exponent)
  simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt (power_canonical p base exponent)] using same

theorem power_eq_reduced_integer (base : Int) (exponent : Nat) :
    power p base exponent = normalize p (base ^ exponent) := by
  rw [power_value, normalize_value, Int.cast_pow]

theorem power_reference (base : Nat) (exponent : Nat) :
    power p base exponent = Cryptopals.ModularArithmetic.powMod base exponent p := by
  rw [power_value, Int.cast_natCast, ← Nat.cast_pow, ZMod.val_natCast, ModularArithmetic.powMod_eq]

def counted (p : Nat) (accumulator base : Int) (exponent : Nat) : Int × (Nat × Nat) :=
  if _zero : exponent = 0 then (accumulator, 0, 0) else
    let later := counted p (if exponent % 2 = 0 then accumulator else accumulator * base % (p : Int))
      (base * base % (p : Int)) (exponent / 2)
    (later.1, later.2.1 + 1, later.2.2 + (if exponent % 2 = 0 then 1 else 2))
termination_by exponent
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero _zero) (by decide)

theorem counted_value (p : Nat) (accumulator base : Int) (exponent : Nat) :
    (counted p accumulator base exponent).1 = loop p accumulator base exponent := by
  induction exponent using Nat.strong_induction_on generalizing accumulator base with
  | h exponent ih =>
      rw [counted, loop]
      split
      · rfl
      next nonzero =>
        exact ih (exponent / 2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide)) _ _

theorem counted_budget (p : Nat) (accumulator base : Int) (exponent : Nat) :
    (counted p accumulator base exponent).2.1 = exponent.size ∧
      (counted p accumulator base exponent).2.2 ≤ 2 * exponent.size := by
  induction exponent using Nat.strong_induction_on generalizing accumulator base with
  | h exponent ih =>
      rw [counted]
      split
      next zero => simp [zero]
      next nonzero =>
        have half := ih (exponent / 2) (Nat.div_lt_self (Nat.pos_of_ne_zero nonzero) (by decide))
          (if exponent % 2 = 0 then accumulator else accumulator * base % (p : Int)) (base * base % (p : Int))
        have size : (exponent / 2).size + 1 = exponent.size := by
          have recurrence : (BinaryScalarLoop.counts exponent).1 =
              (BinaryScalarLoop.counts (exponent / 2)).1 + 1 := by
            rw [BinaryScalarLoop.counts]
            split
            · contradiction
            · rfl
          simpa only [BinaryScalarLoop.counts_iterations] using recurrence.symm
        dsimp only
        have operations : (if exponent % 2 = 0 then 1 else 2) ≤ 2 := by split <;> decide
        constructor
        · omega
        · omega

end Cryptopals.ManualModularPower
