import SEAAtkinDivisorPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Original-input height bounds for every reached divisor, residual,
increment and raw-square temporary in shrinking trial division. -/
namespace Cryptopals.SEAAtkinDivisorBounds

def height (original : Nat) : Nat := original.size+2

theorem height_positive (original : Nat) : 1≤height original := by unfold height; omega

theorem offset_bits (original value : Nat) (bounded : value≤original+2) : value.size≤height original := by
  apply Nat.size_le.mpr
  have upper := Nat.lt_size_self original
  have positive : 0<2^original.size := by positivity
  unfold height
  rw [pow_add]
  norm_num only [Nat.reducePow]
  nlinarith

theorem residual_bits (original value : Nat) (bounded : value≤original) : value.size≤height original :=
  offset_bits original value (by omega)

theorem next_divisor (csharp : Bool) (original value divisor : Nat) (lower : 2≤divisor)
    (active : SEAAtkinDivisorPrices.running csharp value divisor) (bounded : value≤original) : divisor+1≤original+2 := by
  have domain := SEAAtkinDivisorPrices.running_domain csharp value divisor lower active
  omega

theorem reached_square_bits (original divisor : Nat) (bounded : divisor≤original+2) :
    (divisor*divisor).size≤2*height original := by
  have bits := offset_bits original divisor bounded
  have product := SchoofCrtStepWork.product_bits divisor divisor (height original) (height original) bits bits
  omega

end Cryptopals.SEAAtkinDivisorBounds
