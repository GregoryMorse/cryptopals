import SchoofPsi19LowerProductChunk10

/-! Kernel-checked Ψ₉·Ψ₁₀ coefficient cells 88–88. -/
namespace Cryptopals.SchoofPsi19LowerProductChunk11

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_88 : (denote lowerProduct).coeff 88 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 88 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

end Cryptopals.SchoofPsi19LowerProductChunk11
