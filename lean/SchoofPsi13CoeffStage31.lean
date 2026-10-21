import SchoofPsi13BezoutData

/-! Generated coefficient checks 93 through 95 for the published
    Ψ13 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi13CoeffStage31

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi13BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_93 : bezoutSum.coeff 93 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_94 : bezoutSum.coeff 94 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_95 : bezoutSum.coeff 95 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi13CoeffStage31
