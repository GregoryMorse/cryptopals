import SchoofPsi19ClassicalStep3Chunk6

/-! Kernel-checked Ψ19 coefficient cells 56–63. -/
namespace Cryptopals.SchoofPsi19ClassicalStep3Chunk7

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_56 : (denote rightCore).coeff 56 =
    (denote psi8 * denote tenCube).coeff 56 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_57 : (denote rightCore).coeff 57 =
    (denote psi8 * denote tenCube).coeff 57 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_58 : (denote rightCore).coeff 58 =
    (denote psi8 * denote tenCube).coeff 58 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_59 : (denote rightCore).coeff 59 =
    (denote psi8 * denote tenCube).coeff 59 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_60 : (denote rightCore).coeff 60 =
    (denote psi8 * denote tenCube).coeff 60 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_61 : (denote rightCore).coeff 61 =
    (denote psi8 * denote tenCube).coeff 61 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_62 : (denote rightCore).coeff 62 =
    (denote psi8 * denote tenCube).coeff 62 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_63 : (denote rightCore).coeff 63 =
    (denote psi8 * denote tenCube).coeff 63 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep3Chunk7
