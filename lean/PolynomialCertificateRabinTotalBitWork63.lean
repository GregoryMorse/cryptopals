import PolynomialCertificateRabinSquareBitWork63
import PolynomialCertificateRabinWitnessBitWork63
import PolynomialCertificateRabinXorWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialCertificateRabinTotalBitWork63

open PolynomialCertificateRabinWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

/-- A conservative combined charge for every accepted Rabin factor
certificate: modular squares, witness GCDs with monic normalization, and
source-selected witness XORs. -/
def acceptedRabinBitCharge (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) : Nat :=
  PolynomialCertificateRabinSquareBitWork63.factorSquareBitsSum entries
      (acceptedGood entries remaining accepted) +
    PolynomialCertificateRabinWitnessBitWork63.witnessBitsSum entries
      (acceptedGood entries remaining accepted) +
    128 * PolynomialCertificateRabinXorWork63.metricSum
      PolynomialCertificateRabinXorWork63.factorXorCalls entries
      (acceptedGood entries remaining accepted)

theorem accepted_rabin_bit_charge_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    acceptedRabinBitCharge entries remaining accepted ≤
      remaining *
        (128 * RabinSquareBitWork63.squareBitCap (remaining + 1) +
          RabinWitnessBitWork63.witnessBitCap (remaining + 1) +
          128 * RabinWitnessXorWork63.witnessXorCap (remaining + 1)) := by
  have squares :=
    PolynomialCertificateRabinSquareBitWork63.accepted_rabin_square_bits_le_degree
      entries remaining accepted
  have witnesses :=
    PolynomialCertificateRabinWitnessBitWork63.accepted_witness_bits_le_degree
      entries remaining accepted
  have xors :=
    PolynomialCertificateRabinXorWork63.accepted_xor_bit_charge_le_degree
      entries remaining accepted
  change
    PolynomialCertificateRabinSquareBitWork63.factorSquareBitsSum entries
        (acceptedGood entries remaining accepted) +
      PolynomialCertificateRabinWitnessBitWork63.witnessBitsSum entries
        (acceptedGood entries remaining accepted) +
      128 * PolynomialCertificateRabinXorWork63.metricSum
        PolynomialCertificateRabinXorWork63.factorXorCalls entries
        (acceptedGood entries remaining accepted) ≤ _
  calc
    _ ≤ remaining * (128 * RabinSquareBitWork63.squareBitCap (remaining + 1)) +
        remaining * RabinWitnessBitWork63.witnessBitCap (remaining + 1) +
        128 * (remaining * RabinWitnessXorWork63.witnessXorCap (remaining + 1)) :=
      Nat.add_le_add (Nat.add_le_add squares witnesses) xors
    _ = _ := by ring

end Cryptopals.PolynomialCertificateRabinTotalBitWork63
