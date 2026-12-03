import RSA61PowWork

set_option autoImplicit false
set_option Elab.async false

/-! Counted companion for every prime-factor lower-period power test.
The value is the source `List.all` predicate; the work charges every
factor, including tests skipped by Boolean short circuiting. -/
namespace Cryptopals.RSA61LowerPowerWork

open ModularArithmetic

def lowerPassCounted (base n : Nat) : List Nat → Bool × Nat
  | [] => (true, 0)
  | factor :: rest =>
      let head := GroupEntry.countedPower base ((n - 1) / factor) n
      let tail := lowerPassCounted base n rest
      (decide (head.1 ≠ 1) && tail.1, head.2 + tail.2)

theorem lower_pass_value (base n : Nat) (factors : List Nat) :
    (lowerPassCounted base n factors).1 =
      factors.all (fun factor => decide (powMod base ((n - 1) / factor) n ≠ 1)) := by
  induction factors with
  | nil => rfl
  | cons factor rest ih =>
      simp only [lowerPassCounted, List.all_cons,
        GroupEntry.counted_value, ih]

theorem lower_pass_work_le (base n : Nat) (factors : List Nat)
    (width : n < 2 ^ 128) :
    (lowerPassCounted base n factors).2 ≤ factors.length * 256 := by
  induction factors with
  | nil => simp [lowerPassCounted]
  | cons factor rest ih =>
      have exponentWidth : (n - 1) / factor < 2 ^ 128 :=
        (Nat.div_le_self _ _).trans_lt ((Nat.sub_le n 1).trans_lt width)
      have head := RSA61PowWork.counted_pow_128 base ((n - 1) / factor) n
        exponentWidth
      have tail := ih
      simp only [lowerPassCounted, List.length_cons, Nat.succ_mul]
      omega

end Cryptopals.RSA61LowerPowerWork
