import PolynomialCertificateManualRabinScan63
import PolynomialCertificateCombinedWork63

set_option autoImplicit false
set_option Elab.async false

/-! Uniform bit-position account for the admitted factor-certificate Rabin
route. The source's degree/multiplicity and prime-control integers are at most
32 bits. One 32-bit quotient/remainder, list cell, or guard is charged up to
1024 bit positions. Explicit target scans use their tighter 32-bit charge. -/
namespace Cryptopals.PolynomialCertificateUniformBitWork63

open PolynomialPostcondition63 PolynomialCertificateRabinWork63
open PolynomialCertificatePrimeWork63 PolynomialCertificateGuardWork63
open PolynomialCertificateManualRabinScan63

abbrev Entry := SquareFreeSource63.Entry

def primeControlWork (entries : List Entry) (remaining : Nat)
    (accepted : budgetCheck entries remaining = true) : Nat :=
  let good := acceptedGood entries remaining accepted
  coveredPrimeWorkSum entries good + foundAppendCellsSum entries good +
    terminalAppendCellsSum entries good + primeGuardsSum entries good

theorem prime_control_work_le (entries : List Entry) (remaining : Nat)
    (accepted : budgetCheck entries remaining = true) :
    primeControlWork entries remaining accepted <=
      3 * remaining * remaining + 11 * remaining := by
  have covered := accepted_prime_control_and_list_work_le entries remaining accepted
  change
    coveredPrimeWorkSum entries (acceptedGood entries remaining accepted) +
      foundAppendCellsSum entries (acceptedGood entries remaining accepted) +
      terminalAppendCellsSum entries (acceptedGood entries remaining accepted) +
      primeGuardsSum entries (acceptedGood entries remaining accepted) <= _
  omega

noncomputable def certificateBitCharge (entries : List Entry) (remaining : Nat)
    (accepted : budgetCheck entries remaining = true) : Nat :=
  PolynomialCertificateRabinTotalBitWork63.acceptedRabinBitCharge
      entries remaining accepted +
    1024 * primeControlWork entries remaining accepted +
    manualScanBitCharge entries remaining accepted

def certificateBitCap (degree : Nat) : Nat :=
  degree *
    (128 * RabinSquareBitWork63.squareBitCap (degree + 1) +
      RabinWitnessBitWork63.witnessBitCap (degree + 1) +
      128 * RabinWitnessXorWork63.witnessXorCap (degree + 1)) +
    1024 * (3 * degree * degree + 11 * degree) +
    32 * (2 * degree * degree)

theorem accepted_certificate_bit_charge_le (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    certificateBitCharge entries remaining accepted <=
      certificateBitCap remaining := by
  have rabin :=
    PolynomialCertificateRabinTotalBitWork63.accepted_rabin_bit_charge_le_degree
      entries remaining accepted
  have control := prime_control_work_le entries remaining accepted
  have scan := accepted_manual_scan_le_degree_square entries remaining accepted
  unfold certificateBitCharge certificateBitCap manualScanBitCharge
  exact Nat.add_le_add
    (Nat.add_le_add rabin (Nat.mul_le_mul_left 1024 control))
    (Nat.mul_le_mul_left 32 scan)

/-- The non-field Rabin certificate overhead on the admitted degree-four
input: at most 92 prime-control cells and 32 target comparisons. -/
theorem accepted_certificate_bit_charge_le_four (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true)
    (small : remaining <= 4) :
    certificateBitCharge entries remaining accepted <=
      remaining *
        (128 * RabinSquareBitWork63.squareBitCap (remaining + 1) +
          RabinWitnessBitWork63.witnessBitCap (remaining + 1) +
          128 * RabinWitnessXorWork63.witnessXorCap (remaining + 1)) +
        95232 := by
  have rabin :=
    PolynomialCertificateRabinTotalBitWork63.accepted_rabin_bit_charge_le_degree
      entries remaining accepted
  have control := prime_control_work_le entries remaining accepted
  have control92 : primeControlWork entries remaining accepted <= 92 := by
    nlinarith
  have scan := accepted_manual_scan_bit_le_four entries remaining accepted small
  unfold certificateBitCharge
  omega

end Cryptopals.PolynomialCertificateUniformBitWork63
