import SchoofPsi19CoeffStage32

/-! Generated coefficient checks 99 through 101 for the published
    Ψ19 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi19CoeffStage33

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi19BezoutData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_99 : bezoutSum.coeff 99 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_100 : bezoutSum.coeff 100 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_101 : bezoutSum.coeff 101 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi19CoeffStage33
