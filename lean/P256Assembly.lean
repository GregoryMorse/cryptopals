import P256CarryFault

/-! Word-level flag semantics of the historical Plan9 `p256SubInternal` sequence.
    The four individual 64-bit subtraction/addition limbs are still abstracted. -/

namespace Cryptopals.P256CarryFault

def registerModulus : Nat := 2 ^ 64

def subtractBorrow (a b : Nat) : Bool := a < b

def wrappedDifference (a b : Nat) : Nat :=
  if b ≤ a then a - b else limbModulus + a - b

def addCarry (a b : Nat) : Bool :=
  limbModulus ≤ wrappedDifference a b + prime

def correctedWord (a b : Nat) : Nat :=
  let sum := wrappedDifference a b + prime
  if limbModulus ≤ sum then sum - limbModulus else sum

def selectorRegisterOfFlags (borrow carry : Bool) : Nat :=
  ((if borrow then registerModulus - 1 else 0) +
    (if carry then 1 else 0)) % registerModulus

def selectorRegister (a b : Nat) : Nat :=
  selectorRegisterOfFlags (subtractBorrow a b) (addCarry a b)

def assemblySub (a b : Nat) : Nat :=
  if selectorRegister a b = 0 then correctedWord a b
  else wrappedDifference a b

theorem register_modulus_pos : 0 < registerModulus := by decide

theorem selector_register_zero_iff_flags (borrow carry : Bool) :
    selectorRegisterOfFlags borrow carry = 0 ↔ borrow = carry := by
  cases borrow <;> cases carry <;> decide

theorem selector_register_zero_iff (a b : Nat) :
    selectorRegister a b = 0 ↔ subtractBorrow a b = addCarry a b := by
  exact selector_register_zero_iff_flags _ _

theorem borrow_always_carries (a b : Nat)
    (hb : b < prime) (hab : a < b) :
    addCarry a b = true := by
  have hp := prime_add_gap
  simp [addCarry, wrappedDifference, show ¬b ≤ a by omega]
  omega

theorem assembly_sub_eq_buggy (a b : Nat)
    (_ha : a < prime) (hb : b < prime) :
    assemblySub a b = buggySub a b := by
  have hp := prime_add_gap
  by_cases hle : b ≤ a
  · by_cases hgap : a - b < gap
    · have hbor : subtractBorrow a b = false := by
        simp [subtractBorrow, not_lt.mpr hle]
      have hcarry : addCarry a b = false := by
        simp [addCarry, wrappedDifference, hle]
        omega
      have hselector : selectorRegister a b = 0 :=
        (selector_register_zero_iff a b).mpr (by rw [hbor, hcarry])
      have hcorrect : correctedWord a b = a - b + prime := by
        simp [correctedWord, wrappedDifference, hle]
        omega
      simp [assemblySub, hselector, hcorrect, buggySub, hle, hgap]
    · have hbor : subtractBorrow a b = false := by
        simp [subtractBorrow, not_lt.mpr hle]
      have hcarry : addCarry a b = true := by
        simp [addCarry, wrappedDifference, hle]
        omega
      have hselector : selectorRegister a b ≠ 0 := by
        intro hz
        have eq := (selector_register_zero_iff a b).mp hz
        rw [hbor, hcarry] at eq
        cases eq
      simp [assemblySub, hselector, wrappedDifference, hle, buggySub, hgap]
  · have hab : a < b := by omega
    have hbor : subtractBorrow a b = true := by
      simp [subtractBorrow, hab]
    have hcarry := borrow_always_carries a b hb hab
    have hselector : selectorRegister a b = 0 :=
      (selector_register_zero_iff a b).mpr (by rw [hbor, hcarry])
    have hcorrect : correctedWord a b = a + prime - b := by
      have hc : limbModulus ≤ limbModulus + a - b + prime := by omega
      simp [correctedWord, wrappedDifference, hle, hc]
      omega
    simp [assemblySub, hselector, hcorrect, buggySub, hle]

theorem no_borrow_no_carry_iff_trigger (a b : Nat)
    (hb : b < prime) :
    (subtractBorrow a b = false ∧ addCarry a b = false) ↔ carryTrigger a b := by
  have hp := prime_add_gap
  by_cases hle : b ≤ a
  · have hbor : subtractBorrow a b = false := by
      simp [subtractBorrow, not_lt.mpr hle]
    have hcarry : addCarry a b = false ↔ a - b < gap := by
      simp [addCarry, wrappedDifference, hle]
      omega
    simp [carryTrigger, hle, hbor, hcarry]
  · have hab : a < b := by omega
    have hbor : subtractBorrow a b = true := by simp [subtractBorrow, hab]
    have hcarry := borrow_always_carries a b hb hab
    simp [carryTrigger, hle, hbor, hcarry]

theorem assembly_sub_noncanonical_iff (a b : Nat)
    (ha : a < prime) (hb : b < prime) :
    prime ≤ assemblySub a b ↔ carryTrigger a b := by
  rw [assembly_sub_eq_buggy a b ha hb]
  exact buggy_sub_noncanonical_iff a b ha hb

theorem assembly_sub_field_residue (a b : Nat)
    (ha : a < prime) (hb : b < prime) :
    assemblySub a b % prime = reducedSub a b := by
  rw [assembly_sub_eq_buggy a b ha hb]
  exact buggy_sub_field_residue a b ha hb

end Cryptopals.P256CarryFault
