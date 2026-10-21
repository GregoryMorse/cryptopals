import SchoofPsi19ClassicalStep3Chunk11

/-! Kernel-checked Ψ19 coefficient cells 96–103. -/
namespace Cryptopals.SchoofPsi19ClassicalStep3Chunk12

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote rightCore).coeff 96 =
    (denote psi8 * denote tenCube).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_97 : (denote rightCore).coeff 97 =
    (denote psi8 * denote tenCube).coeff 97 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_98 : (denote rightCore).coeff 98 =
    (denote psi8 * denote tenCube).coeff 98 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_99 : (denote rightCore).coeff 99 =
    (denote psi8 * denote tenCube).coeff 99 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_100 : (denote rightCore).coeff 100 =
    (denote psi8 * denote tenCube).coeff 100 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_101 : (denote rightCore).coeff 101 =
    (denote psi8 * denote tenCube).coeff 101 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_102 : (denote rightCore).coeff 102 =
    (denote psi8 * denote tenCube).coeff 102 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

theorem coeff_103 : (denote rightCore).coeff 103 =
    (denote psi8 * denote tenCube).coeff 103 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    rightCore, psi8, tenCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep3Chunk12
