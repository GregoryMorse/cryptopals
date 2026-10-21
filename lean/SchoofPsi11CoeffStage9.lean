import SchoofPsi11PublishedData

/-! Generated coefficient checks 27 through 29 for the published
    Ψ11 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi11CoeffStage9

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi11PublishedData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_27 : bezoutSum.coeff 27 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_28 : bezoutSum.coeff 28 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_29 : bezoutSum.coeff 29 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi11CoeffStage9
