import SchoofPsi19ClassicalStep0Chunk7

/-! Kernel-checked Ψ19 coefficient cells 64–71. -/
namespace Cryptopals.SchoofPsi19ClassicalStep0Chunk8

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_64 : (denote tenSquare).coeff 64 =
    (denote psi10 * denote psi10).coeff 64 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_65 : (denote tenSquare).coeff 65 =
    (denote psi10 * denote psi10).coeff 65 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_66 : (denote tenSquare).coeff 66 =
    (denote psi10 * denote psi10).coeff 66 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_67 : (denote tenSquare).coeff 67 =
    (denote psi10 * denote psi10).coeff 67 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_68 : (denote tenSquare).coeff 68 =
    (denote psi10 * denote psi10).coeff 68 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_69 : (denote tenSquare).coeff 69 =
    (denote psi10 * denote psi10).coeff 69 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_70 : (denote tenSquare).coeff 70 =
    (denote psi10 * denote psi10).coeff 70 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_71 : (denote tenSquare).coeff 71 =
    (denote psi10 * denote psi10).coeff 71 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep0Chunk8
