import SchoofPsi19SevenEightProductChunk3

/-! Kernel-checked Ψ₇·Ψ₈ coefficient cells 32–39. -/
namespace Cryptopals.SchoofPsi19SevenEightProductChunk4

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_32 : (denote lowerProduct).coeff 32 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 32 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_33 : (denote lowerProduct).coeff 33 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 33 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_34 : (denote lowerProduct).coeff 34 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 34 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_35 : (denote lowerProduct).coeff 35 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 35 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_36 : (denote lowerProduct).coeff 36 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 36 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_37 : (denote lowerProduct).coeff 37 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 37 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_38 : (denote lowerProduct).coeff 38 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 38 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_39 : (denote lowerProduct).coeff 39 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 39 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

end Cryptopals.SchoofPsi19SevenEightProductChunk4
