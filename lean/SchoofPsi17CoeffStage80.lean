import SchoofPsi17BezoutData

/-! Generated coefficient checks 240 through 242 for the published
    Ψ17 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi17CoeffStage80

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi17BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_240 : bezoutSum.coeff 240 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_241 : bezoutSum.coeff 241 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_242 : bezoutSum.coeff 242 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi17CoeffStage80
