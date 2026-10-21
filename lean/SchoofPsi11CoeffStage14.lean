import SchoofPsi11PublishedData

/-! Generated coefficient checks 42 through 44 for the published
    Ψ11 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi11CoeffStage14

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi11PublishedData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_42 : bezoutSum.coeff 42 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_43 : bezoutSum.coeff 43 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

theorem coeff_44 : bezoutSum.coeff 44 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    integerDerivative, castCoefficients, field]
  decide

end Cryptopals.SchoofPsi11CoeffStage14
