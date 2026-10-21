import SchoofPsi19ClassicalStep0Chunk0

/-! Kernel-checked Ψ19 coefficient cells 8–15. -/
namespace Cryptopals.SchoofPsi19ClassicalStep0Chunk1

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_8 : (denote tenSquare).coeff 8 =
    (denote psi10 * denote psi10).coeff 8 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_9 : (denote tenSquare).coeff 9 =
    (denote psi10 * denote psi10).coeff 9 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_10 : (denote tenSquare).coeff 10 =
    (denote psi10 * denote psi10).coeff 10 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_11 : (denote tenSquare).coeff 11 =
    (denote psi10 * denote psi10).coeff 11 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_12 : (denote tenSquare).coeff 12 =
    (denote psi10 * denote psi10).coeff 12 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_13 : (denote tenSquare).coeff 13 =
    (denote psi10 * denote psi10).coeff 13 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_14 : (denote tenSquare).coeff 14 =
    (denote psi10 * denote psi10).coeff 14 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_15 : (denote tenSquare).coeff 15 =
    (denote psi10 * denote psi10).coeff 15 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep0Chunk1
