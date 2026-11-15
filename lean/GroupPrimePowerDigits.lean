import Mathlib.GroupTheory.OrderOfElement
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! Base-radix digit arithmetic and the actual Pohlig–Hellman projection.
The exponent appears only as a correctness witness, never as program input.
Radices need not be prime; the paper's prime-base variant is a specialization.
-/
namespace Cryptopals.GroupPrimePowerDigits

theorem digit_update (exponent radix index : Nat) :
    exponent % radix^index + (exponent / radix^index % radix)*radix^index =
      exponent % radix^(index+1) := by
  rw [pow_succ, Nat.mod_mul]
  ring

theorem digit_lt (exponent radix index : Nat) (positive : 0 < radix) :
    exponent / radix^index % radix < radix :=
  Nat.mod_lt _ positive

theorem prefix_lt (exponent radix index : Nat) (positive : 0 < radix) :
    exponent % radix^index < radix^index :=
  Nat.mod_lt _ (pow_pos positive _)

theorem quotient_block (period radix index : Nat) (positive : 0 < radix)
    (divides : radix^(index+1) ∣ period) :
    radix^index * (period / radix^(index+1)) = period / radix := by
  have expanded : (period / radix^(index+1)) * (radix^index * radix) = period := by
    simpa only [pow_succ] using Nat.div_mul_cancel divides
  have same : radix * (radix^index * (period / radix^(index+1))) = period := by
    simpa only [Nat.mul_assoc, Nat.mul_comm, Nat.mul_left_comm] using expanded
  calc
    _ = (radix * (radix^index * (period / radix^(index+1)))) / radix :=
      (Nat.mul_div_cancel_left _ positive).symm
    _ = period / radix := by rw [same]

theorem lower_power_divides (radix exponent index period : Nat)
    (within : index ≤ exponent) (divides : radix^exponent ∣ period) :
    radix^index ∣ period :=
  (pow_dvd_pow radix within).trans divides

variable {G : Type*} [CommGroup G]

theorem remainder_cancel (base : G) (exponent radix index : Nat) :
    base^exponent / base^(exponent % radix^index) =
      base^(radix^index * (exponent / radix^index)) := by
  have split : base^exponent =
      base^(exponent % radix^index) * base^(radix^index * (exponent / radix^index)) := by
    rw [← pow_add, Nat.mod_add_div]
  rw [split]
  simp

theorem projected_digit (base target : G) (period radix exponent index : Nat)
    (positive : 0 < radix) (divides : radix^(index+1) ∣ period)
    (projectedOrder : orderOf (base^(period/radix)) = radix)
    (targetValue : target = base^exponent) :
    (target / base^(exponent % radix^index))^(period / radix^(index+1)) =
      (base^(period/radix))^(exponent / radix^index % radix) := by
  rw [targetValue, remainder_cancel]
  calc
    _ = (base^(radix^index * (period / radix^(index+1))))^(exponent / radix^index) := by
      simp only [← pow_mul]
      congr 1
      ring
    _ = (base^(period/radix))^(exponent / radix^index) := by
      rw [quotient_block period radix index positive divides]
    _ = _ := by
      have periodic := pow_mod_orderOf (base^(period/radix)) (exponent / radix^index)
      simpa only [projectedOrder] using periodic.symm

end Cryptopals.GroupPrimePowerDigits
