import SchoofPsi19SevenEightProductChunk2

/-! Kernel-checked Ψ₇·Ψ₈ coefficient cells 24–31. -/
namespace Cryptopals.SchoofPsi19SevenEightProductChunk3

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_24 : (denote lowerProduct).coeff 24 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 24 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_25 : (denote lowerProduct).coeff 25 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 25 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_26 : (denote lowerProduct).coeff 26 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 26 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_27 : (denote lowerProduct).coeff 27 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 27 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_28 : (denote lowerProduct).coeff 28 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 28 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_29 : (denote lowerProduct).coeff 29 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 29 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_30 : (denote lowerProduct).coeff 30 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 30 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_31 : (denote lowerProduct).coeff 31 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 31 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

end Cryptopals.SchoofPsi19SevenEightProductChunk3
