import GF128WordGCD
import GF128WordTraceLength63

set_option autoImplicit false

namespace Cryptopals.GF128WordMonicWork63

open GF128WordPolynomial GF128WordGCD GF128WordTraceLength63

abbrev Word := GF128Bit.Word

theorem scale_words_length (factor : Word) (value : List Word) :
    (scaleWords factor value).length = value.length := by
  induction value with
  | nil => rfl
  | cons first rest ih => simp only [scaleWords, List.length_cons, ih]

structure MonicWork where
  result : List Word
  cells : Nat
  fieldMultiplications : Nat
  fieldInversions : Nat

/-- Charged passes through the executable monic normalization: initial trim,
    final-coefficient lookup, coefficient scaling, and final trim. -/
def monicWordsWithWork (value : List Word) : MonicWork :=
  let normalized := trimWords value
  if empty : normalized = [] then
    ⟨[], value.length, 0, 0⟩
  else
    let scaled := scaleWords
      (GF128Power.inverseWord (normalized.getLast empty)) normalized
    ⟨trimWords scaled,
      value.length + normalized.length + normalized.length + scaled.length,
      normalized.length, 1⟩

theorem monic_work_result (value : List Word) :
    (monicWordsWithWork value).result = monicWords value := by
  by_cases empty : trimWords value = []
  · simp [monicWordsWithWork, monicWords, empty]
  · simp [monicWordsWithWork, monicWords, empty]

theorem monic_work_cells_le (value : List Word) :
    (monicWordsWithWork value).cells ≤ 4 * value.length := by
  by_cases empty : trimWords value = []
  · simp [monicWordsWithWork, empty]
    omega
  · have trimmed := trimWords_length_le value
    simp only [monicWordsWithWork, empty, dite_false]
    rw [scale_words_length]
    omega

theorem monic_work_field_mul_le (value : List Word) :
    (monicWordsWithWork value).fieldMultiplications ≤ value.length := by
  by_cases empty : trimWords value = []
  · simp [monicWordsWithWork, empty]
  · have trimmed := trimWords_length_le value
    simpa only [monicWordsWithWork, empty, dite_false] using trimmed

theorem monic_work_field_inverse_le (value : List Word) :
    (monicWordsWithWork value).fieldInversions ≤ 1 := by
  by_cases empty : trimWords value = []
  · simp [monicWordsWithWork, empty]
  · simp [monicWordsWithWork, empty]

end Cryptopals.GF128WordMonicWork63
