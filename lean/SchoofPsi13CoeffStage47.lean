import SchoofPsi13BezoutData

/-! Generated coefficient checks 141 through 143 for the published
    Ψ13 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi13CoeffStage47

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi13BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_141 : bezoutSum.coeff 141 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_142 : bezoutSum.coeff 142 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_143 : bezoutSum.coeff 143 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi13CoeffStage47
