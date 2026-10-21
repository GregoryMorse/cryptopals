import SchoofPsi17SevenCoeffStage25

/-! Generated coefficient checks 78 through 80 for the published
    Ψ17 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi17SevenCoeffStage26

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi17SevenData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_78 : bezoutSum.coeff 78 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_79 : bezoutSum.coeff 79 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_80 : bezoutSum.coeff 80 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi17SevenCoeffStage26
