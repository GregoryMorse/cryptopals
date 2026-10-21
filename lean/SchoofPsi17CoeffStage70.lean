import SchoofPsi17CoeffStage69

/-! Generated coefficient checks 210 through 212 for the published
    Ψ17 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi17CoeffStage70

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi17BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_210 : bezoutSum.coeff 210 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_211 : bezoutSum.coeff 211 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_212 : bezoutSum.coeff 212 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi17CoeffStage70
