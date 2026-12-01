import GF128BitWork63
import GCM65LowbitWork65

set_option autoImplicit false

namespace Cryptopals.GCM65MapBuildCost65

open GF128Bit GF128BitWork63

/-- The 17 source squaring passes, each over all 128 basis columns. The
argument records the exact pre-square values and can be instantiated with
the previously verified host Frobenius recurrence. -/
def squareUnits (before : Fin 17 → Fin 128 → Word) : Nat :=
  ∑ power : Fin 17, ∑ column : Fin 128,
    bitUnits (multiplyWithWork (before power column) (before power column))

/-- The 17 × 128 editable-bit maps, each evaluating all 128 columns. -/
def deltaUnits (after : Fin 17 → Fin 128 → Word) : Nat :=
  ∑ power : Fin 17, ∑ delta : Fin 128, ∑ column : Fin 128,
    bitUnits (multiplyWithWork (1 <<< delta.val) (after power column))

/-- The affine length-delta multiplication map has 128 columns. -/
def lengthMapUnits (coefficient : Word) : Nat :=
  ∑ column : Fin 128,
    bitUnits (multiplyWithWork coefficient (1 <<< column.val))

theorem square_units_cap (before : Fin 17 → Fin 128 → Word) :
    squareUnits before ≤ 214466560 := by
  have bound : squareUnits before ≤
      ∑ _power : Fin 17, ∑ _column : Fin 128, 98560 := by
    unfold squareUnits
    apply Finset.sum_le_sum
    intro power _
    apply Finset.sum_le_sum
    intro column _
    exact multiply_work_bit_units_le _ _
  norm_num at bound ⊢
  exact bound

theorem delta_units_cap (after : Fin 17 → Fin 128 → Word) :
    deltaUnits after ≤ 27451719680 := by
  have bound : deltaUnits after ≤
      ∑ _power : Fin 17, ∑ _delta : Fin 128,
        ∑ _column : Fin 128, 98560 := by
    unfold deltaUnits
    apply Finset.sum_le_sum
    intro power _
    apply Finset.sum_le_sum
    intro delta _
    apply Finset.sum_le_sum
    intro column _
    exact multiply_work_bit_units_le _ _
  norm_num at bound ⊢
  exact bound

theorem length_map_units_cap (coefficient : Word) :
    lengthMapUnits coefficient ≤ 12615680 := by
  have bound : lengthMapUnits coefficient ≤
      ∑ _column : Fin 128, 98560 := by
    unfold lengthMapUnits
    apply Finset.sum_le_sum
    intro column _
    exact multiply_work_bit_units_le _ _
  norm_num at bound ⊢
  exact bound

theorem all_map_multiply_units_cap
    (before after : Fin 17 → Fin 128 → Word) (coefficient : Word) :
    squareUnits before + deltaUnits after + lengthMapUnits coefficient ≤
      27678801920 := by
  have square := square_units_cap before
  have delta := delta_units_cap after
  have length := length_map_units_cap coefficient
  omega

/-- Both hosts inspect at most every output bit of each generated column.
C# uses fixed scans; Python's low-bit loop visits no more than this count. -/
def transposeTests : Nat :=
  (∑ _power : Fin 17, ∑ _delta : Fin 128,
    ∑ _column : Fin 128, ∑ _output : Fin 128, 1) +
  (∑ _column : Fin 128, ∑ _output : Fin 128, 1)

theorem transpose_tests_exact : transposeTests = 35667968 := by
  norm_num [transposeTests]

end Cryptopals.GCM65MapBuildCost65
