import SchoofPsi19LowerCoeffStage88

/-! Generated coefficient checks 267 through 267 for the published
    Ψ19 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi19LowerCoeffStage89

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_267 : bezoutSum.coeff 267 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi19LowerCoeffStage89
