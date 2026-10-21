import SchoofPsi19LowerCoeffStage14

/-! Generated coefficient checks 45 through 47 for the published
    Ψ19 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi19LowerCoeffStage15

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_45 : bezoutSum.coeff 45 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_46 : bezoutSum.coeff 46 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_47 : bezoutSum.coeff 47 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi19LowerCoeffStage15
