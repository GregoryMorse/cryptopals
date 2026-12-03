import PolynomialCheckedRouteComposedWork63
import PolynomialPublicCertificateUniformBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Uniform bit-position subledger for five source-shaped components of the
checked factorizer. A cell/control unit carrying at most one 128-bit word is
charged 1024 bit positions. The field and listed-XOR terms retain their
already proved bit-position charges. This does not claim whole-host coverage. -/
namespace Cryptopals.PolynomialCheckedUniformSubledger63

open GF128WordPolynomial GF128WordDivision PolynomialNormalization63
open PolynomialCheckedCachedDdfAccount63
open PolynomialCheckedPipelineOutputWork63
open PolynomialPublicCertificateUniformBitWork63

abbrev Word := GF128Bit.Word

def squareFreeBitCharge (input : SquareFreeSource63.Input) : Nat :=
  1024 * (SquareFreeCoveredWork63.coveredUnitCharge input +
    SquareFreeCoveredWork63.coveredControlCalls input) +
    SquareFreeCoveredWork63.coveredFieldBitCharge input

def squareFreeBitCap (degree : Nat) : Nat :=
  1024 * (SquareFreeCoveredWork63.coveredUnitCap degree +
    SquareFreeCoveredWork63.coveredControlCap degree) +
    SquareFreeCoveredWork63.coveredFieldBitCap degree

theorem square_free_bit_charge_le (input : SquareFreeSource63.Input) :
    squareFreeBitCharge input <=
      squareFreeBitCap (denote input.value).natDegree := by
  have units := SquareFreeCoveredWork63.covered_unit_charge_le input
  have controls := SquareFreeCoveredWork63.covered_control_calls_le input
  have fields := SquareFreeCoveredWork63.covered_field_bit_charge_le input
  unfold squareFreeBitCharge squareFreeBitCap
  exact Nat.add_le_add
    (Nat.mul_le_mul_left 1024 (Nat.add_le_add units controls)) fields

def ddfSourceBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  1024 * (checkedSourceCells value nonempty +
    checkedPipelineOutputCells (normalized value nonempty)) +
    checkedSourceListedXorBits value nonempty

def ddfSourceBitCap (degree : Nat) : Nat :=
  1024 * (sourceCellCap degree + 3 * degree) +
    sourceListedXorBitCap degree

theorem ddf_source_bit_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    ddfSourceBitCharge value nonempty <=
      ddfSourceBitCap (denote value).natDegree := by
  have cells := checked_source_cells_le value nonempty
  have output := factor_entries_with_output_cells_le_degree value nonempty
  change checkedPipelineOutputCells (normalized value nonempty) <=
    3 * (denote value).natDegree at output
  have xors := checked_source_listed_xor_bits_le value nonempty
  unfold ddfSourceBitCharge ddfSourceBitCap
  exact Nat.add_le_add
    (Nat.mul_le_mul_left 1024 (Nat.add_le_add cells output)) xors

noncomputable def partialBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  let input := normalized value nonempty
  (GF128WordMonicBitWork63.monicWordsWithBitWork value).bitCharge +
    squareFreeBitCharge input +
    PolynomialDdfCheckedBitBudget63.tracedDdfBits input +
    ddfSourceBitCharge value nonempty +
    acceptedPostconditionBitCharge value nonempty

def partialBitCap (length degree : Nat) : Nat :=
  (length + 256) * GF128WordDivisionBitWork63.BitCap +
    squareFreeBitCap degree +
    PolynomialFactorCachedDdfCovered63.cachedDdfBitCap degree +
    ddfSourceBitCap degree +
    postconditionBitCap degree

theorem partial_bit_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree <= 4) :
    partialBitCharge value nonempty <=
      partialBitCap value.length (denote value).natDegree := by
  let input := normalized value nonempty
  have normalizedDegree : (denote input.value).natDegree =
      (denote value).natDegree := normalized_degree value nonempty
  have monic := GF128WordMonicBitWork63.monic_bit_charge_le_length value
  have squarefree := square_free_bit_charge_le input
  rw [normalizedDegree] at squarefree
  have ddf := PolynomialDdfCheckedBitBudget63.traced_ddf_bits_le_degree input
  rw [normalizedDegree] at ddf
  have ddfCap : PolynomialDdfCheckedBitBudget63.tracedDdfBits input <=
      PolynomialFactorCachedDdfCovered63.cachedDdfBitCap
        (denote value).natDegree := by
    simpa only [PolynomialFactorCachedDdfCovered63.cachedDdfBitCap] using ddf
  have source := ddf_source_bit_charge_le value nonempty
  have postcondition := accepted_postcondition_bit_charge_le_degree_four
    value nonempty degreeBound
  unfold partialBitCharge partialBitCap
  dsimp only
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add (Nat.add_le_add monic squarefree) ddfCap) source)
    postcondition

end Cryptopals.PolynomialCheckedUniformSubledger63
