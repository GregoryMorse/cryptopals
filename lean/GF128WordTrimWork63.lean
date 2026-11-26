import GF128WordTraceLength63

set_option autoImplicit false

/-! Logical cost annotation for one call to the source `trimWords` recursion.
The fields charge input-node visits, output conses, and zero-word comparisons;
the annotation itself is not an alternative executable trim implementation. -/
namespace Cryptopals.GF128WordTrimWork63

open GF128WordPolynomial

abbrev Word := GF128Bit.Word

structure TrimWork where
  result : List Word
  inspected : Nat
  allocated : Nat
  zeroComparisons : Nat

def trimWithWork (value : List Word) : TrimWork :=
  ⟨trimWords value, value.length + 1,
    (trimWords value).length, value.length⟩

theorem trim_with_work_result (value : List Word) :
    (trimWithWork value).result = trimWords value := rfl

theorem trim_with_work_inspected (value : List Word) :
    (trimWithWork value).inspected = value.length + 1 := rfl

theorem trim_with_work_allocated_eq_result_length (value : List Word) :
    (trimWithWork value).allocated = (trimWithWork value).result.length := rfl

theorem trim_with_work_allocated_le (value : List Word) :
    (trimWithWork value).allocated ≤ value.length :=
  GF128WordTraceLength63.trimWords_length_le value

theorem trim_with_work_zero_comparisons (value : List Word) :
    (trimWithWork value).zeroComparisons = value.length := rfl

def trimCellCharge (value : List Word) : Nat :=
  (trimWithWork value).inspected + (trimWithWork value).allocated

theorem trim_cell_charge_le (value : List Word) :
    trimCellCharge value ≤ 2 * value.length + 1 := by
  have inspected := trim_with_work_inspected value
  have allocated := trim_with_work_allocated_le value
  unfold trimCellCharge
  omega

end Cryptopals.GF128WordTrimWork63
