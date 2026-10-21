import SchoofPsi19SevenEightProductChunk1

/-! Kernel-checked Ψ₇·Ψ₈ coefficient cells 16–23. -/
namespace Cryptopals.SchoofPsi19SevenEightProductChunk2

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_16 : (denote lowerProduct).coeff 16 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 16 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_17 : (denote lowerProduct).coeff 17 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 17 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_18 : (denote lowerProduct).coeff 18 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 18 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_19 : (denote lowerProduct).coeff 19 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 19 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_20 : (denote lowerProduct).coeff 20 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 20 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_21 : (denote lowerProduct).coeff 21 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 21 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_22 : (denote lowerProduct).coeff 22 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 22 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_23 : (denote lowerProduct).coeff 23 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 23 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

end Cryptopals.SchoofPsi19SevenEightProductChunk2
