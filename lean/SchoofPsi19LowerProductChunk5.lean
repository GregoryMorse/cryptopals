import SchoofPsi19LowerProductChunk4

/-! Kernel-checked Ψ₉·Ψ₁₀ coefficient cells 40–47. -/
namespace Cryptopals.SchoofPsi19LowerProductChunk5

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_40 : (denote lowerProduct).coeff 40 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 40 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_41 : (denote lowerProduct).coeff 41 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 41 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_42 : (denote lowerProduct).coeff 42 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 42 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_43 : (denote lowerProduct).coeff 43 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 43 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_44 : (denote lowerProduct).coeff 44 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 44 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_45 : (denote lowerProduct).coeff 45 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 45 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_46 : (denote lowerProduct).coeff 46 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 46 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_47 : (denote lowerProduct).coeff 47 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 47 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

end Cryptopals.SchoofPsi19LowerProductChunk5
