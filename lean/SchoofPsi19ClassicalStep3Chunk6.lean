import SchoofPsi19ClassicalStep3Chunk5

/-! Kernel-checked Ψ19 coefficient cells 48–55. -/
namespace Cryptopals.SchoofPsi19ClassicalStep3Chunk6

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_48 : (denote rightCore).coeff 48 =
    (denote psi8 * denote tenCube).coeff 48 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_49 : (denote rightCore).coeff 49 =
    (denote psi8 * denote tenCube).coeff 49 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_50 : (denote rightCore).coeff 50 =
    (denote psi8 * denote tenCube).coeff 50 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_51 : (denote rightCore).coeff 51 =
    (denote psi8 * denote tenCube).coeff 51 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_52 : (denote rightCore).coeff 52 =
    (denote psi8 * denote tenCube).coeff 52 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_53 : (denote rightCore).coeff 53 =
    (denote psi8 * denote tenCube).coeff 53 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_54 : (denote rightCore).coeff 54 =
    (denote psi8 * denote tenCube).coeff 54 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_55 : (denote rightCore).coeff 55 =
    (denote psi8 * denote tenCube).coeff 55 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep3Chunk6
