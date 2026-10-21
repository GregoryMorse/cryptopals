import SchoofPsi19SevenEightProductChunk4

/-! Kernel-checked Ψ₇·Ψ₈ coefficient cells 40–47. -/
namespace Cryptopals.SchoofPsi19SevenEightProductChunk5

open Cryptopals.SchoofPsi19SevenEightData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_40 : (denote lowerProduct).coeff 40 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 40 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_41 : (denote lowerProduct).coeff 41 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 41 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_42 : (denote lowerProduct).coeff 42 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 42 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_43 : (denote lowerProduct).coeff 43 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 43 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_44 : (denote lowerProduct).coeff 44 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 44 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_45 : (denote lowerProduct).coeff 45 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 45 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_46 : (denote lowerProduct).coeff 46 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 46 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

theorem coeff_47 : (denote lowerProduct).coeff 47 =
    (denote Cryptopals.SchoofPsi7PublishedData.coefficients * denote Cryptopals.SchoofPsi13ClassicalData.psi8).coeff 47 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    lowerProduct, Cryptopals.SchoofPsi7PublishedData.coefficients, Cryptopals.SchoofPsi13ClassicalData.psi8] <;> decide

end Cryptopals.SchoofPsi19SevenEightProductChunk5
