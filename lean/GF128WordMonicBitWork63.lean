import GF128WordMonicWork63
import GF128PowerWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordMonicBitWork63

open GF128WordPolynomial GF128WordGCD GF128WordMonicWork63
open GF128BitWork63 GF128PowerWork63

abbrev Word := GF128Bit.Word

/-- Instrument exactly the coefficient multiplications in `scaleWords`. -/
def scaleWithBitWork (factor : Word) : List Word → List Word × Nat
  | [] => ([], 0)
  | value :: rest =>
      let first := multiplyWithWork factor value
      let later := scaleWithBitWork factor rest
      (first.result :: later.1, bitUnits first + later.2)

theorem scale_bit_result (factor : Word) (value : List Word) :
    (scaleWithBitWork factor value).1 = scaleWords factor value := by
  induction value with
  | nil => rfl
  | cons first rest ih =>
      simp only [scaleWithBitWork, scaleWords, ih, multiply_work_result]

theorem scale_bit_charge_le (factor : Word) (value : List Word) :
    (scaleWithBitWork factor value).2 ≤ value.length * (770 * 128) := by
  induction value with
  | nil => rfl
  | cons first rest ih =>
      have one := multiply_work_bit_units_le factor first
      simp only [scaleWithBitWork, List.length_cons]
      omega

structure MonicBitWork where
  result : List Word
  bitCharge : Nat

/-- The same branches as `monicWords`, using the source-shaped charges for its
    one inversion and all coefficient multiplications. -/
def monicWordsWithBitWork (value : List Word) : MonicBitWork :=
  let normalized := trimWords value
  if empty : normalized = [] then ⟨[], 0⟩
  else
    let inversion := inverseWithWork (normalized.getLast empty)
    let scaled := scaleWithBitWork inversion.result normalized
    ⟨trimWords scaled.1, inversion.bitCharge + scaled.2⟩

theorem monic_bit_result (value : List Word) :
    (monicWordsWithBitWork value).result = monicWords value := by
  by_cases empty : trimWords value = []
  · simp [monicWordsWithBitWork, monicWords, empty]
  · simp only [monicWordsWithBitWork, monicWords, empty, dite_false]
    rw [scale_bit_result, inverse_work_result]

theorem monic_bit_charge_le_counts (value : List Word) :
    (monicWordsWithBitWork value).bitCharge ≤
      (monicWordsWithWork value).fieldMultiplications * (770 * 128) +
        (monicWordsWithWork value).fieldInversions * (256 * (770 * 128)) := by
  by_cases empty : trimWords value = []
  · simp [monicWordsWithBitWork, monicWordsWithWork, empty]
  · have inversion := inverse_work_bit_charge_le
      ((trimWords value).getLast empty)
    have scaling := scale_bit_charge_le
      (inverseWithWork ((trimWords value).getLast empty)).result
      (trimWords value)
    simp only [monicWordsWithBitWork, monicWordsWithWork, empty, dite_false]
    omega

theorem monic_bit_charge_le_length (value : List Word) :
    (monicWordsWithBitWork value).bitCharge ≤
      (value.length + 256) * (770 * 128) := by
  have counts := monic_bit_charge_le_counts value
  have multiplications := monic_work_field_mul_le value
  have inversions := monic_work_field_inverse_le value
  omega

end Cryptopals.GF128WordMonicBitWork63
