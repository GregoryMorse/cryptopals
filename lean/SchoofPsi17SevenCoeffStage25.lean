import SchoofPsi17SevenCoeffStage24

/-! Generated coefficient checks 75 through 77 for the published
    Ψ17 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi17SevenCoeffStage25

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi17SevenData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_75 : bezoutSum.coeff 75 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_76 : bezoutSum.coeff 76 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_77 : bezoutSum.coeff 77 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi17SevenCoeffStage25
