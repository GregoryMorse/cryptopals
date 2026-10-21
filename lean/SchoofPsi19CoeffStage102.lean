import SchoofPsi19CoeffStage101

/-! Generated coefficient checks 306 through 308 for the published
    Ψ19 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi19CoeffStage102

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi19BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_306 : bezoutSum.coeff 306 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_307 : bezoutSum.coeff 307 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_308 : bezoutSum.coeff 308 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi19CoeffStage102
