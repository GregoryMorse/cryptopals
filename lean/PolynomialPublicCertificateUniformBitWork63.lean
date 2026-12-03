import PolynomialPublicCertificateAccount63
import PolynomialCertificateUniformBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Lift the accepted Rabin certificate bit account through the public
postcondition reconstruction. List-cell visits are conservatively charged
1024 bit positions each on the admitted degree-four route. -/
namespace Cryptopals.PolynomialPublicCertificateUniformBitWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialCertificateBudgetBridge63
open PolynomialReconstructionTrimWork63
open PolynomialReconstructionWidth63
open PolynomialCertificateUniformBitWork63

abbrev Word := GF128Bit.Word

noncomputable def acceptedPostconditionBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  certificateBitCharge result.entries (denote value).natDegree
      (accepted_result_budget_check value nonempty) +
    1024 * reconstructionWithTrimCells result.entries result.leading +
    reconstructionWithTrimBits result.entries result.leading

def postconditionBitCap (degree : Nat) : Nat :=
  degree *
      (128 * RabinSquareBitWork63.squareBitCap (degree + 1) +
        RabinWitnessBitWork63.witnessBitCap (degree + 1) +
        128 * RabinWitnessXorWork63.witnessXorCap (degree + 1)) +
    95232 +
    1024 * (degree * schoolbookCellCap (degree + 1) +
      2 * (degree + 1) + 1) +
    (degree * schoolbookBitCap (degree + 1) + 128 * (degree + 1))

theorem accepted_postcondition_bit_charge_le_degree_four (value : List Word)
    (nonempty : trimWords value ≠ [])
    (small : (denote value).natDegree <= 4) :
    acceptedPostconditionBitCharge value nonempty <=
      postconditionBitCap (denote value).natDegree := by
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  let degree := (denote value).natDegree
  have certificate := accepted_certificate_bit_charge_le_four
    result.entries degree (accepted_result_budget_check value nonempty) small
  have cells := accepted_reconstruction_with_trim_cells_le_degree
    degree result.entries (accepted_result_degree_budget value nonempty)
    result.leading
  have bits := accepted_reconstruction_with_trim_bits_le_degree
    degree result.entries (accepted_result_degree_budget value nonempty)
    result.leading
  unfold acceptedPostconditionBitCharge postconditionBitCap
  exact Nat.add_le_add
    (Nat.add_le_add certificate (Nat.mul_le_mul_left 1024 cells)) bits

end Cryptopals.PolynomialPublicCertificateUniformBitWork63
