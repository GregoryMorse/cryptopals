import RSA61PowerBitWork
import RSA61LowerPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! Bit-priced companion for each full lower-factor power-test list. -/
namespace Cryptopals.RSA61LowerPowerBitWork

open ModularArithmetic
open RSA61PowerBitWork

def lowerPassBits (base n : Nat) : List Nat → Bool × Nat
  | [] => (true, 0)
  | factor :: rest =>
      let head := bitCountedPower base ((n - 1) / factor) n
      let tail := lowerPassBits base n rest
      (decide (head.1 ≠ 1) && tail.1, head.2 + tail.2)

theorem lower_pass_bits_value (base n : Nat) (factors : List Nat) :
    (lowerPassBits base n factors).1 =
      factors.all (fun factor => decide (powMod base ((n - 1) / factor) n ≠ 1)) := by
  induction factors with
  | nil => rfl
  | cons factor rest ih =>
      simp only [lowerPassBits, List.all_cons, bit_counted_value, ih]

theorem lower_pass_bits_work_le (base n : Nat) (factors : List Nat)
    (positive : 0 < n) (baseBound : base < 2 ^ 256)
    (width : n < 2 ^ 128) :
    (lowerPassBits base n factors).2 ≤ factors.length * 128100000 := by
  induction factors with
  | nil => simp [lowerPassBits]
  | cons factor rest ih =>
      have exponentWidth : (n - 1) / factor < 2 ^ 128 :=
        (Nat.div_le_self _ _).trans_lt ((Nat.sub_le n 1).trans_lt width)
      have head := bit_counted_cost_le_128 base ((n - 1) / factor) n
        positive baseBound exponentWidth width
      have tail := ih
      simp only [lowerPassBits, List.length_cons, Nat.succ_mul]
      omega

end Cryptopals.RSA61LowerPowerBitWork
