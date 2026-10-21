import SchoofPsi17LowerCoeffStage10

/-! Generated coefficient checks 33 through 35 for the published
    Ψ17 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi17LowerCoeffStage11

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi17LowerData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_33 : bezoutSum.coeff 33 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_34 : bezoutSum.coeff 34 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_35 : bezoutSum.coeff 35 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi17LowerCoeffStage11
