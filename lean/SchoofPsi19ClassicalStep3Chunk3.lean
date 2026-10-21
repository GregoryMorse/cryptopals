import SchoofPsi19ClassicalStep3Chunk2

/-! Kernel-checked Ψ19 coefficient cells 24–31. -/
namespace Cryptopals.SchoofPsi19ClassicalStep3Chunk3

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_24 : (denote rightCore).coeff 24 =
    (denote psi8 * denote tenCube).coeff 24 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_25 : (denote rightCore).coeff 25 =
    (denote psi8 * denote tenCube).coeff 25 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_26 : (denote rightCore).coeff 26 =
    (denote psi8 * denote tenCube).coeff 26 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_27 : (denote rightCore).coeff 27 =
    (denote psi8 * denote tenCube).coeff 27 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_28 : (denote rightCore).coeff 28 =
    (denote psi8 * denote tenCube).coeff 28 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_29 : (denote rightCore).coeff 29 =
    (denote psi8 * denote tenCube).coeff 29 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_30 : (denote rightCore).coeff 30 =
    (denote psi8 * denote tenCube).coeff 30 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_31 : (denote rightCore).coeff 31 =
    (denote psi8 * denote tenCube).coeff 31 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep3Chunk3
