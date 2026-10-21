import SchoofPsi19SevenEightCoeffStage50

/-! Generated coefficient checks 153 through 155 for the published
    Ψ19 Bézout identity. Each field sum is independently reduced by Lean. -/
namespace Cryptopals.SchoofPsi19SevenEightCoeffStage51

set_option maxRecDepth 8192

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofTorsionRing
open Polynomial

theorem coeff_153 : bezoutSum.coeff 153 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_154 : bezoutSum.coeff 154 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

theorem coeff_155 : bezoutSum.coeff 155 = 0 := by
  simp [bezoutSum, Polynomial.coeff_add, Polynomial.coeff_mul,
    coefficients, bezoutLeft, bezoutRight,
    castCoefficients, field]
  decide

end Cryptopals.SchoofPsi19SevenEightCoeffStage51
