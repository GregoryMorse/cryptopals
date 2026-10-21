import SchoofPsi13BezoutData

/-! Generated coefficient checks 57 through 59 for the published
    Ψ13 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi13CoeffStage19

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi13BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_57 : bezoutSum.coeff 57 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_58 : bezoutSum.coeff 58 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_59 : bezoutSum.coeff 59 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi13CoeffStage19
