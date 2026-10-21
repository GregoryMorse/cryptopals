import SchoofPsi19ClassicalStep1Chunk0

/-! Kernel-checked Ψ19 coefficient cells 8–15. -/
namespace Cryptopals.SchoofPsi19ClassicalStep1Chunk1

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_8 : (denote tenCube).coeff 8 =
    (denote tenSquare * denote psi10).coeff 8 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_9 : (denote tenCube).coeff 9 =
    (denote tenSquare * denote psi10).coeff 9 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_10 : (denote tenCube).coeff 10 =
    (denote tenSquare * denote psi10).coeff 10 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_11 : (denote tenCube).coeff 11 =
    (denote tenSquare * denote psi10).coeff 11 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_12 : (denote tenCube).coeff 12 =
    (denote tenSquare * denote psi10).coeff 12 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_13 : (denote tenCube).coeff 13 =
    (denote tenSquare * denote psi10).coeff 13 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_14 : (denote tenCube).coeff 14 =
    (denote tenSquare * denote psi10).coeff 14 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_15 : (denote tenCube).coeff 15 =
    (denote tenSquare * denote psi10).coeff 15 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep1Chunk1
