import P256RawSubtraction
import LimbSubtractionCompletion

set_option autoImplicit false

/-! Both actual manual word-loop routes have the complete raw subtraction
semantics. Every borrow, correction carry and selector test is derived. -/
namespace Cryptopals.P256RawSubtractionWords

open P256CarryLimb P256CarryFault

theorem correction_numeric (input : Words) (within : bounded input) :
    let result := addChain input primeWords
    result.2 = (if limbModulus ≤ pack input + prime then 1 else 0) ∧
      pack result.1 = (if limbModulus ≤ pack input + prime then pack input + prime - limbModulus else pack input + prime) := by
  let result := addChain input primeWords
  have law := addChain_correct input primeWords within primeWords_bounded
  have equation : pack result.1 + limbModulus * result.2 = pack input + prime := by
    simpa only [result, primeWords_pack, radix_four] using law.1
  have lowBound : pack result.1 < limbModulus := by
    rw [← radix_four]
    exact pack_lt_radix_four result.1 law.2.1
  rcases Nat.le_one_iff_eq_zero_or_eq_one.1 law.2.2 with zero | one
  · change result.2 = 0 at zero
    rw [zero, mul_zero, Nat.add_zero] at equation
    have noCarry : ¬ limbModulus ≤ pack input + prime := by omega
    exact ⟨by simp only [noCarry, ite_false]; exact zero, by simp only [noCarry, ite_false]; exact equation⟩
  · change result.2 = 1 at one
    rw [one, mul_one] at equation
    have carry : limbModulus ≤ pack input + prime := by omega
    have value : pack result.1 = pack input + prime - limbModulus := by omega
    exact ⟨by simp only [carry, ite_true]; exact one,
      by simp only [carry, ite_true]; exact value⟩

theorem limb_eq_assembly (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    limbOutput left right = assemblySub left right := by
  let subtraction := subChain (unpack left) (unpack right)
  let correction := addChain subtraction.1 primeWords
  have subLaw := subChain_correct (unpack left) (unpack right) (unpack_bounded left) (unpack_bounded right)
  have subNumeric := subChain_numeric left right (by simpa only [radix_four] using leftBound) (by simpa only [radix_four] using rightBound)
  have equation : pack subtraction.1 + right = left + limbModulus * subtraction.2 := by
    simpa only [radix_four] using subNumeric.1
  have borrow : subtraction.2 = if left < right then 1 else 0 := subNumeric.2
  have wrapped : pack subtraction.1 = wrappedDifference left right := by
    by_cases less : left < right
    · rw [borrow, ite_eq_left less, mul_one] at equation
      simp only [wrappedDifference, ite_eq_right (by omega : ¬ right ≤ left)]
      omega
    · rw [borrow, ite_eq_right less, mul_zero, Nat.add_zero] at equation
      simp only [wrappedDifference, ite_eq_left (by omega : right ≤ left)]
      omega
  have addLaw := addChain_correct subtraction.1 primeWords subLaw.2.1 primeWords_bounded
  have numerical := correction_numeric subtraction.1 subLaw.2.1
  have corrected : pack correction.1 = correctedWord left right := by
    rw [numerical.2, wrapped]
    rfl
  have selected : selector subtraction.2 correction.2 = 0 ↔ selectorRegister left right = 0 := by
    rw [selector_zero_iff _ _ subLaw.2.2 addLaw.2.2, selector_register_zero_iff,
      borrow, numerical.1, wrapped]
    by_cases less : left < right <;> by_cases carry : limbModulus ≤ wrappedDifference left right + prime <;>
      simp [subtractBorrow, addCarry, less, carry]
  change (if selector subtraction.2 correction.2 = 0 then pack correction.1 else pack subtraction.1) = assemblySub left right
  simp only [selected, corrected, wrapped, assemblySub]

theorem python_raw (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    LimbSubtractionCompletion.python left right = P256RawSubtraction.rawValue left right :=
  (LimbSubtractionCompletion.python_exact left right).trans
    ((limb_eq_assembly left right leftBound rightBound).trans (P256RawSubtraction.assembly_exact left right leftBound rightBound))

theorem csharp_raw (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    LimbSubtractionCompletion.csharp left right = P256RawSubtraction.rawValue left right :=
  (LimbSubtractionCompletion.csharp_exact left right).trans
    ((limb_eq_assembly left right leftBound rightBound).trans (P256RawSubtraction.assembly_exact left right leftBound rightBound))

theorem python_residue_iff (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    LimbSubtractionCompletion.python left right % prime = P256RawSubtraction.fieldDifference left right ↔ right ≤ left + prime := by
  rw [python_raw left right leftBound rightBound]
  exact P256RawSubtraction.residue_iff left right leftBound rightBound

theorem csharp_residue_iff (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    LimbSubtractionCompletion.csharp left right % prime = P256RawSubtraction.fieldDifference left right ↔ right ≤ left + prime := by
  rw [csharp_raw left right leftBound rightBound]
  exact P256RawSubtraction.residue_iff left right leftBound rightBound

theorem raw_output_bounds (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    LimbSubtractionCompletion.python left right < limbModulus ∧ LimbSubtractionCompletion.csharp left right < limbModulus := by
  rw [python_raw left right leftBound rightBound, csharp_raw left right leftBound rightBound]
  exact ⟨P256RawSubtraction.value_bounded left right leftBound rightBound, P256RawSubtraction.value_bounded left right leftBound rightBound⟩

end Cryptopals.P256RawSubtractionWords
