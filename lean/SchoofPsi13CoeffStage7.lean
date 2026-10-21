import SchoofPsi13BezoutData

/-! Generated coefficient checks 21 through 23 for the published
    Ψ13 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi13CoeffStage7

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi13BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_21 : bezoutSum.coeff 21 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_22 : bezoutSum.coeff 22 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_23 : bezoutSum.coeff 23 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi13CoeffStage7
