import PolynomialDdfCheckedCellBudget63
import PolynomialDdfCheckedBitBudget63
import PolynomialEdfPublicFactorLeaves63
import PolynomialFactorCoveredComponents63

set_option autoImplicit false

namespace Cryptopals.PolynomialFactorCachedDdfCovered63

open GF128WordPolynomial GF128WordDivision
open PolynomialEdfPublicFactorWords63

def cachedDdfBitCap (degree : Nat) : Nat :=
  degree *
    (8 * (128 * PolynomialDdfSchoolbookBudget63.schoolbookBitCap (degree + 1)) +
     4 * PolynomialDdfDirectDivisionBitBudget63.divisionBitCap (degree + 3) +
     8 * (128 * PolynomialDdfSquareDivisionBitBudget63.squareDivisionBitCap
       (degree + 1)) +
     7 * PolynomialDdfGcdBitBudget63.gcdBitCap (degree + 3))

def cachedDdfCellCap (degree : Nat) : Nat :=
  degree *
    (8 * (128 * DdfCachedSquareWork63.squareCellCap (degree + 1)) +
     7 * PolynomialDdfGcdCellBudget63.gcdCellCap (degree + 3) +
     5 * PolynomialDdfDivisionCellBudget63.divisionCellCap (degree + 3))

def cachedDdfControlCap (degree : Nat) : Nat :=
  degree * (degree + 11) + degree * (degree + 2)

def cachedDdfCoveredCap (degree : Nat) : Nat :=
  cachedDdfBitCap degree + cachedDdfCellCap degree +
    cachedDdfControlCap degree

/-- Source-shaped field-bit, call-tree list-cell, and control-cell charges
    for cached DDF on the checked square-free layers. -/
noncomputable def checkedCachedDdfCharge (input : SquareFreeSource63.Input) : Nat :=
  PolynomialDdfCheckedBitBudget63.tracedDdfBits input +
    PolynomialDdfCheckedCellBudget63.checkedSourceCells input +
    PolynomialDdfCheckedCellBudget63.checkedControlCells input

theorem checked_cached_ddf_charge_le (input : SquareFreeSource63.Input) :
    checkedCachedDdfCharge input ≤
      cachedDdfCoveredCap (denote input.value).natDegree := by
  have bits := PolynomialDdfCheckedBitBudget63.traced_ddf_bits_le_degree input
  have cells := PolynomialDdfCheckedCellBudget63.checked_source_cells_le input
  have control := PolynomialDdfCheckedCellBudget63.checked_control_cells_le input
  unfold checkedCachedDdfCharge cachedDdfCoveredCap
    cachedDdfBitCap cachedDdfCellCap cachedDdfControlCap
  exact Nat.add_le_add (Nat.add_le_add bits cells) control

noncomputable def factorWordsCachedDdfCharge (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedCachedDdfCharge (normalizedInput value nonempty)

theorem factor_words_cached_ddf_charge_le (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    factorWordsCachedDdfCharge value nonempty ≤
      cachedDdfCoveredCap (denote value).natDegree := by
  have bound := checked_cached_ddf_charge_le (normalizedInput value nonempty)
  rw [normalized_degree_eq value nonempty] at bound
  exact bound

/-- The charged cached-DDF route has already been proved to return exactly
    the public arbitrary-input factorization result. -/
theorem factor_words_cached_route_result (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    GF128WordFullFactorization.factorWords value nonempty =
      PolynomialEdfPublicFactorLeaves63.cachedLayerLeaves
        (PolynomialDdfCheckedLayerBudget63.Layers
          (normalizedInput value nonempty))
        (PolynomialDdfCheckedLayerBudget63.traced_good
          (normalizedInput value nonempty)) :=
  PolynomialEdfPublicFactorLeaves63.factor_words_eq_cached_leaves value nonempty

/-- This larger named charge combines checked public-path components with
    the output-equivalent cached-DDF source model. It excludes uncharged
    operations and is not a complete runtime assertion. -/
noncomputable def coveredCachedFactorCharge (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialFactorCoveredComponents63.coveredFactorComponents value nonempty +
    factorWordsCachedDdfCharge value nonempty

theorem covered_cached_factor_charge_le (value : List GF128WordPolynomial.Word)
    (nonempty : trimWords value ≠ []) :
    coveredCachedFactorCharge value nonempty ≤
      PolynomialFactorCoveredComponents63.coveredFactorComponentsCap
        value.length (denote value).natDegree +
      cachedDdfCoveredCap (denote value).natDegree := by
  exact Nat.add_le_add
    (PolynomialFactorCoveredComponents63.covered_factor_components_le value nonempty)
    (factor_words_cached_ddf_charge_le value nonempty)

end Cryptopals.PolynomialFactorCachedDdfCovered63
