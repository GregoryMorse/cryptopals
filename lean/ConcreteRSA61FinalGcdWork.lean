import ConcreteRSA61CrtWork
import ConcreteDuplicateRSA61
import ConcreteRSA61GlobalInverseWork
import EuclideanWorkBound

set_option autoImplicit false
set_option Elab.async false

/-! After the cross-prime CRT, the pinned manual Challenge 61 route checks
the expected period and coprimality with two explicit Euclidean gcd loops.
The first normal solve retains its native-library reference checks. -/
namespace Cryptopals.ConcreteRSA61FinalGcdWork

open ConcreteDuplicateRSA61Inputs
open SubgroupArithmetic57
open EuclideanWorkBound

def period : Nat := (p - 1).lcm (q - 1)

theorem manual_period_formula (left right : Nat) :
    left / gcdLoop left right * right = left.lcm right := by
  rw [gcd_loop_correct]
  have divides : Nat.gcd left right ∣ left :=
    Nat.gcd_dvd_left _ _
  calc
    left / Nat.gcd left right * right =
        right * (left / Nat.gcd left right) :=
      Nat.mul_comm _ _
    _ = right * left / Nat.gcd left right :=
      (Nat.mul_div_assoc right divides).symm
    _ = left * right / Nat.gcd left right := by
      rw [Nat.mul_comm right left]
    _ = left.lcm right := (Nat.lcm_eq_mul_div left right).symm

theorem manual_exponent_coprime : gcdLoop exponent period = 1 := by
  rw [gcd_loop_correct]
  exact ConcreteDuplicateRSA61.replacement_exponent_coprime_period

theorem input_widths :
    p - 1 < 2 ^ 128 ∧ q - 1 < 2 ^ 128 ∧
    exponent < 2 ^ 256 ∧ period < 2 ^ 256 := by
  refine ⟨by decide, by decide, by decide, ?_⟩
  simpa only [period, ConcreteRSA61GlobalInverseWork.replacementPeriod] using
    ConcreteRSA61GlobalInverseWork.global_inverse_inputs.2.2.2.2.2

theorem generic_two_gcd_cost_le (left right exponent modulus : Nat)
    (leftBound : left < 2 ^ 128) (rightBound : right < 2 ^ 128)
    (exponentBound : exponent < 2 ^ 256)
    (modulusBound : modulus < 2 ^ 256) :
    cost left right + cost exponent modulus ≤ 153964854 := by
  have first := cost_binary_bound left right 128 leftBound rightBound
  have second := cost_binary_bound exponent modulus 256 exponentBound modulusBound
  have leftCap : (2 * 128 + 3) ^ 3 = 17373979 := by norm_num
  have rightCap : (2 * 256 + 3) ^ 3 = 136590875 := by norm_num
  rw [leftCap] at first
  rw [rightCap] at second
  omega

end Cryptopals.ConcreteRSA61FinalGcdWork
