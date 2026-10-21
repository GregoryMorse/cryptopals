import SchoofPsi17LowerCoeffStage70

/-! Generated coefficient checks 213 through 213 for the published
    Ψ17 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi17LowerCoeffStage71

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi17LowerData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_213 : bezoutSum.coeff 213 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi17LowerCoeffStage71
