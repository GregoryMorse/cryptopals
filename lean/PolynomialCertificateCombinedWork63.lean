import PolynomialCertificateRabinTotalBitWork63
import PolynomialCertificateGuardWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialCertificateCombinedWork63

open PolynomialCertificateRabinWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

/-- Field-operation bit charges plus one unit per source-shaped prime-control
or list-cell operation. Nat division bit costs are not included here. -/
def acceptedCertificateMixedCharge (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) : Nat :=
  PolynomialCertificateRabinTotalBitWork63.acceptedRabinBitCharge
      entries remaining accepted +
    (PolynomialCertificatePrimeWork63.coveredPrimeWorkSum entries
        (acceptedGood entries remaining accepted) +
      PolynomialCertificatePrimeWork63.foundAppendCellsSum entries
        (acceptedGood entries remaining accepted) +
      PolynomialCertificatePrimeWork63.terminalAppendCellsSum entries
        (acceptedGood entries remaining accepted) +
      PolynomialCertificatePrimeWork63.membershipCellsSum entries
        (acceptedGood entries remaining accepted) +
      PolynomialCertificateGuardWork63.primeGuardsSum entries
        (acceptedGood entries remaining accepted))

theorem accepted_certificate_mixed_charge_le_degree
    (entries : List Entry) (remaining : Nat)
    (accepted : budgetCheck entries remaining = true) :
    acceptedCertificateMixedCharge entries remaining accepted ≤
      remaining *
        (128 * RabinSquareBitWork63.squareBitCap (remaining + 1) +
          RabinWitnessBitWork63.witnessBitCap (remaining + 1) +
          128 * RabinWitnessXorWork63.witnessXorCap (remaining + 1)) +
        (3 * remaining * remaining + 11 * remaining) := by
  have rabin :=
    PolynomialCertificateRabinTotalBitWork63.accepted_rabin_bit_charge_le_degree
      entries remaining accepted
  have control :=
    PolynomialCertificateGuardWork63.accepted_prime_control_and_list_work_le
      entries remaining accepted
  change PolynomialCertificateRabinTotalBitWork63.acceptedRabinBitCharge
      entries remaining accepted +
      (PolynomialCertificatePrimeWork63.coveredPrimeWorkSum entries
          (acceptedGood entries remaining accepted) +
        PolynomialCertificatePrimeWork63.foundAppendCellsSum entries
          (acceptedGood entries remaining accepted) +
        PolynomialCertificatePrimeWork63.terminalAppendCellsSum entries
          (acceptedGood entries remaining accepted) +
        PolynomialCertificatePrimeWork63.membershipCellsSum entries
          (acceptedGood entries remaining accepted) +
        PolynomialCertificateGuardWork63.primeGuardsSum entries
          (acceptedGood entries remaining accepted)) ≤ _
  exact Nat.add_le_add rabin control

end Cryptopals.PolynomialCertificateCombinedWork63
