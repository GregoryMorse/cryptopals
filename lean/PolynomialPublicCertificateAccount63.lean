import PolynomialWordRootReadoutWork63
import PolynomialCertificateBudgetBridge63
import PolynomialCertificateCombinedWork63
import PolynomialReconstructionTrimWork63

set_option autoImplicit false
set_option Elab.async false

/-! Add the accepted public postcondition's Rabin/budget-control and
manual reconstruction/trim charges to the factorization/readout subtotal. -/
namespace Cryptopals.PolynomialPublicCertificateAccount63

open GF128WordPolynomial GF128WordDivision
open PolynomialWordRootReadoutWork63
open PolynomialCertificateBudgetBridge63
open PolynomialCertificateCombinedWork63
open PolynomialReconstructionTrimWork63

abbrev Word := GF128Bit.Word

def certificateMixedCap (degree : Nat) : Nat :=
  degree *
      (128 * RabinSquareBitWork63.squareBitCap (degree + 1) +
        RabinWitnessBitWork63.witnessBitCap (degree + 1) +
        128 * RabinWitnessXorWork63.witnessXorCap (degree + 1)) +
    (3 * degree * degree + 11 * degree)

def reconstructionTrimCap (degree : Nat) : Nat :=
  (degree * PolynomialReconstructionWidth63.schoolbookCellCap (degree + 1) +
      2 * (degree + 1) + 1) +
    (degree * PolynomialReconstructionWidth63.schoolbookBitCap (degree + 1) +
      128 * (degree + 1))

def postconditionCap (degree : Nat) : Nat :=
  certificateMixedCap degree + reconstructionTrimCap degree

noncomputable def acceptedPostconditionCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  PolynomialCertificateCombinedWork63.acceptedCertificateMixedCharge
      result.entries (denote value).natDegree
      (accepted_result_budget_check value nonempty) +
    (reconstructionWithTrimCells result.entries result.leading +
      reconstructionWithTrimBits result.entries result.leading)

theorem accepted_postcondition_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    acceptedPostconditionCharge value nonempty ≤
      postconditionCap (denote value).natDegree := by
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  let degree := (denote value).natDegree
  have check :=
    PolynomialCertificateCombinedWork63.accepted_certificate_mixed_charge_le_degree
      result.entries degree (accepted_result_budget_check value nonempty)
  have cells := accepted_reconstruction_with_trim_cells_le_degree
    degree result.entries (accepted_result_degree_budget value nonempty)
    result.leading
  have bits := accepted_reconstruction_with_trim_bits_le_degree
    degree result.entries (accepted_result_degree_budget value nonempty)
    result.leading
  unfold acceptedPostconditionCharge postconditionCap
    certificateMixedCap reconstructionTrimCap
  exact Nat.add_le_add check (Nat.add_le_add cells bits)

noncomputable def publicAccountedCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  factorSortHostRootCharge value nonempty +
    acceptedPostconditionCharge value nonempty

def publicAccountedCap (length degree : Nat) : Nat :=
  factorSortHostRootCap length degree + postconditionCap degree

theorem public_accounted_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicAccountedCharge value nonempty ≤
      publicAccountedCap value.length (denote value).natDegree := by
  unfold publicAccountedCharge publicAccountedCap
  exact Nat.add_le_add
    (factor_sort_host_root_charge_le value nonempty)
    (accepted_postcondition_charge_le value nonempty)

theorem accepted_postcondition_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    PolynomialPostcondition63.factor value = some
      (PolynomialFinalSort63.factorNonzero value nonempty) :=
  PolynomialPostcondition63.factor_accepts value nonempty

end Cryptopals.PolynomialPublicCertificateAccount63
