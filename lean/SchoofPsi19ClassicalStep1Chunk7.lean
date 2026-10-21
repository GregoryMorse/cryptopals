import SchoofPsi19ClassicalStep1Chunk6

/-! Kernel-checked Ψ19 coefficient cells 56–63. -/
namespace Cryptopals.SchoofPsi19ClassicalStep1Chunk7

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_56 : (denote tenCube).coeff 56 =
    (denote tenSquare * denote psi10).coeff 56 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_57 : (denote tenCube).coeff 57 =
    (denote tenSquare * denote psi10).coeff 57 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_58 : (denote tenCube).coeff 58 =
    (denote tenSquare * denote psi10).coeff 58 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_59 : (denote tenCube).coeff 59 =
    (denote tenSquare * denote psi10).coeff 59 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_60 : (denote tenCube).coeff 60 =
    (denote tenSquare * denote psi10).coeff 60 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_61 : (denote tenCube).coeff 61 =
    (denote tenSquare * denote psi10).coeff 61 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_62 : (denote tenCube).coeff 62 =
    (denote tenSquare * denote psi10).coeff 62 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_63 : (denote tenCube).coeff 63 =
    (denote tenSquare * denote psi10).coeff 63 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep1Chunk7
