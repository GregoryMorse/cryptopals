import SchoofPsi19ClassicalStep3Chunk0

/-! Kernel-checked Ψ19 coefficient cells 8–15. -/
namespace Cryptopals.SchoofPsi19ClassicalStep3Chunk1

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_8 : (denote rightCore).coeff 8 =
    (denote psi8 * denote tenCube).coeff 8 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_9 : (denote rightCore).coeff 9 =
    (denote psi8 * denote tenCube).coeff 9 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_10 : (denote rightCore).coeff 10 =
    (denote psi8 * denote tenCube).coeff 10 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_11 : (denote rightCore).coeff 11 =
    (denote psi8 * denote tenCube).coeff 11 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_12 : (denote rightCore).coeff 12 =
    (denote psi8 * denote tenCube).coeff 12 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_13 : (denote rightCore).coeff 13 =
    (denote psi8 * denote tenCube).coeff 13 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_14 : (denote rightCore).coeff 14 =
    (denote psi8 * denote tenCube).coeff 14 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_15 : (denote rightCore).coeff 15 =
    (denote psi8 * denote tenCube).coeff 15 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep3Chunk1
