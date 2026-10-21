import SchoofPsi19LowerProductChunk8

/-! Kernel-checked Ψ₉·Ψ₁₀ coefficient cells 72–79. -/
namespace Cryptopals.SchoofPsi19LowerProductChunk9

open Cryptopals.SchoofPsi19LowerData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_72 : (denote lowerProduct).coeff 72 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 72 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_73 : (denote lowerProduct).coeff 73 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 73 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_74 : (denote lowerProduct).coeff 74 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 74 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_75 : (denote lowerProduct).coeff 75 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 75 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_76 : (denote lowerProduct).coeff 76 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 76 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_77 : (denote lowerProduct).coeff 77 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 77 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_78 : (denote lowerProduct).coeff 78 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 78 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

theorem coeff_79 : (denote lowerProduct).coeff 79 =
    (denote Cryptopals.SchoofPsi17ClassicalData.psi9 * denote Cryptopals.SchoofPsi17ClassicalData.psi10).coeff 79 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi17ClassicalData.psi9, Cryptopals.SchoofPsi17ClassicalData.psi10] <;> decide

end Cryptopals.SchoofPsi19LowerProductChunk9
