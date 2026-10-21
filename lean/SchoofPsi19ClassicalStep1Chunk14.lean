import SchoofPsi19ClassicalStep1Chunk13

/-! Kernel-checked Ψ19 coefficient cells 112–119. -/
namespace Cryptopals.SchoofPsi19ClassicalStep1Chunk14

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_112 : (denote tenCube).coeff 112 =
    (denote tenSquare * denote psi10).coeff 112 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_113 : (denote tenCube).coeff 113 =
    (denote tenSquare * denote psi10).coeff 113 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_114 : (denote tenCube).coeff 114 =
    (denote tenSquare * denote psi10).coeff 114 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_115 : (denote tenCube).coeff 115 =
    (denote tenSquare * denote psi10).coeff 115 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_116 : (denote tenCube).coeff 116 =
    (denote tenSquare * denote psi10).coeff 116 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_117 : (denote tenCube).coeff 117 =
    (denote tenSquare * denote psi10).coeff 117 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_118 : (denote tenCube).coeff 118 =
    (denote tenSquare * denote psi10).coeff 118 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

theorem coeff_119 : (denote tenCube).coeff 119 =
    (denote tenSquare * denote psi10).coeff 119 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenCube, tenSquare, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep1Chunk14
