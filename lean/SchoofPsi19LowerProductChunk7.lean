import SchoofPsi19LowerProductChunk6

/-! Kernel-checked Ψ₉·Ψ₁₀ coefficient cells 56–63. -/
namespace Cryptopals.SchoofPsi19LowerProductChunk7

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_56 : (denote lowerProduct).coeff 56 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 56 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_57 : (denote lowerProduct).coeff 57 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 57 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_58 : (denote lowerProduct).coeff 58 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 58 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_59 : (denote lowerProduct).coeff 59 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 59 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_60 : (denote lowerProduct).coeff 60 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 60 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_61 : (denote lowerProduct).coeff 61 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 61 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_62 : (denote lowerProduct).coeff 62 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 62 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_63 : (denote lowerProduct).coeff 63 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 63 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

end Cryptopals.SchoofPsi19LowerProductChunk7
