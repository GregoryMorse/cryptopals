import GCM65ParametricFallbackVisits65

set_option autoImplicit false

/-! Source-shaped residual signature and certificate bit work for every
certified-window recovery policy. Eight fixed-width primitive bit visits
per coordinate conservatively cover manual dot, shift, OR, parity and
temporary-word handling; span membership is charged over its full width. -/
namespace Cryptopals.GCM65ResidualLoopWork65

open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM64ParametricRecoveryTrace
open Cryptopals.GCM65ParametricFallbackVisits65
open Cryptopals.GCM65FallbackSignatureVisits65
open Cryptopals.GCM65FallbackCertificateVisits65
open Cryptopals.GCM65ExplicitSpanWork65

abbrev Rounds (choose : WindowChoice) (observe : Nat -> Bool) : Nat :=
  (recoveryInputsWith choose observe).length

def residualBitUnits (choose : WindowChoice) (observe : Nat -> Bool)
    (rowCounts : Fin (Rounds choose observe) -> Fin 2 -> Nat)
    (matrix values :
      (round : Fin (Rounds choose observe)) ->
      (attempt : Fin 2) -> Fin (rowCounts round attempt) -> Nat)
    (signatures : Fin (Rounds choose observe) -> Fin 2 -> List Nat) : Nat :=
  let counts := candidateCount choose observe
  let rounds := Rounds choose observe
  8 * allSignatureBitTests rounds counts rowCounts matrix values +
  (8 * 2176) * allCertificateBigDots rounds counts +
  (8 * 128) * allCertificateFieldDots rounds counts +
  allCertificateMapXorBits rounds counts +
  8 * spanXorBitWork rounds (fun round attempt =>
    expandedValues
      (sourceAttemptWidth (counts round) attempt)
      (signatures round attempt) ({0} : Finset Nat) 0)

theorem residual_bit_units_cap (choose : WindowChoice)
    (observe : Nat -> Bool)
    (rowCounts : Fin (Rounds choose observe) -> Fin 2 -> Nat)
    (matrix values :
      (round : Fin (Rounds choose observe)) ->
      (attempt : Fin 2) -> Fin (rowCounts round attempt) -> Nat)
    (signatures : Fin (Rounds choose observe) -> Fin 2 -> List Nat) :
    residualBitUnits choose observe rowCounts matrix values signatures <=
      21000000000000 := by
  have signatureCap := signature_bit_tests_le choose observe
    rowCounts matrix values
  have certificateCaps := certificate_visit_caps choose observe
  have spanCap := span_xor_bit_work_le choose observe signatures
  dsimp only at certificateCaps
  unfold residualBitUnits Rounds
  dsimp only
  omega

end Cryptopals.GCM65ResidualLoopWork65
