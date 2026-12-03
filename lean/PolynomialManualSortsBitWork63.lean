import PolynomialManualArraySortBitWork63
import SquareFreeArraySortBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! One bit-position convention for both manual host insertion sorts:
128 positions per source-shaped key/list step and 1024 per comparison or
shifted final-factor entry. The square-free multiplicity comparison is also
charged at 128 positions. The two traces intentionally overcount overlap. -/
namespace Cryptopals.PolynomialManualSortsBitWork63

open GF128WordPolynomial PolynomialNormalization63

abbrev Word := GF128Bit.Word

def bothSortsBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  SquareFreeArraySortBitWork63.fullSortBitCharge
    (normalized value nonempty) +
  PolynomialManualArraySortBitWork63.factorFullSortBitCharge
    value nonempty

theorem admitted_both_sorts_bit_cap (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree ≤ 4) :
    bothSortsBitCharge value nonempty ≤ 139264 := by
  have squareFree :=
    SquareFreeArraySortBitWork63.degree_four_full_sort_bit_cap
      (normalized value nonempty) (by
        rw [normalized_degree value nonempty]
        exact degreeBound)
  have final :=
    PolynomialManualArraySortBitWork63.chosen_factor_full_sort_bit_cap
      value nonempty degreeBound
  unfold bothSortsBitCharge
  omega

end Cryptopals.PolynomialManualSortsBitWork63