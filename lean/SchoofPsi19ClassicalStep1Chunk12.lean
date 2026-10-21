import SchoofPsi19ClassicalStep1Chunk11

/-! Kernel-checked Ψ19 coefficient cells 96–103. -/
namespace Cryptopals.SchoofPsi19ClassicalStep1Chunk12

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote tenCube).coeff 96 =
    (denote tenSquare * denote psi10).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_97 : (denote tenCube).coeff 97 =
    (denote tenSquare * denote psi10).coeff 97 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_98 : (denote tenCube).coeff 98 =
    (denote tenSquare * denote psi10).coeff 98 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_99 : (denote tenCube).coeff 99 =
    (denote tenSquare * denote psi10).coeff 99 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_100 : (denote tenCube).coeff 100 =
    (denote tenSquare * denote psi10).coeff 100 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_101 : (denote tenCube).coeff 101 =
    (denote tenSquare * denote psi10).coeff 101 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_102 : (denote tenCube).coeff 102 =
    (denote tenSquare * denote psi10).coeff 102 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_103 : (denote tenCube).coeff 103 =
    (denote tenSquare * denote psi10).coeff 103 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep1Chunk12
