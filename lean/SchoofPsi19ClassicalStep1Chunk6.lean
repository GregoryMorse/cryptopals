import SchoofPsi19ClassicalStep1Chunk5

/-! Kernel-checked Ψ19 coefficient cells 48–55. -/
namespace Cryptopals.SchoofPsi19ClassicalStep1Chunk6

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_48 : (denote tenCube).coeff 48 =
    (denote tenSquare * denote psi10).coeff 48 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_49 : (denote tenCube).coeff 49 =
    (denote tenSquare * denote psi10).coeff 49 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_50 : (denote tenCube).coeff 50 =
    (denote tenSquare * denote psi10).coeff 50 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_51 : (denote tenCube).coeff 51 =
    (denote tenSquare * denote psi10).coeff 51 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_52 : (denote tenCube).coeff 52 =
    (denote tenSquare * denote psi10).coeff 52 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_53 : (denote tenCube).coeff 53 =
    (denote tenSquare * denote psi10).coeff 53 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_54 : (denote tenCube).coeff 54 =
    (denote tenSquare * denote psi10).coeff 54 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_55 : (denote tenCube).coeff 55 =
    (denote tenSquare * denote psi10).coeff 55 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep1Chunk6
