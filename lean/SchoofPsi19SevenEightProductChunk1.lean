import SchoofPsi19SevenEightProductChunk0

/-! Kernel-checked Ψ₇·Ψ₈ coefficient cells 8–15. -/
namespace Cryptopals.SchoofPsi19SevenEightProductChunk1

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_8 : (denote lowerProduct).coeff 8 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 8 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_9 : (denote lowerProduct).coeff 9 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 9 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_10 : (denote lowerProduct).coeff 10 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 10 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_11 : (denote lowerProduct).coeff 11 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 11 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_12 : (denote lowerProduct).coeff 12 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 12 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_13 : (denote lowerProduct).coeff 13 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 13 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_14 : (denote lowerProduct).coeff 14 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 14 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_15 : (denote lowerProduct).coeff 15 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 15 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

end Cryptopals.SchoofPsi19SevenEightProductChunk1
