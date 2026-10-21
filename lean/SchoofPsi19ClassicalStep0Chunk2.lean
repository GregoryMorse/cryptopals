import SchoofPsi19ClassicalStep0Chunk1

/-! Kernel-checked Ψ19 coefficient cells 16–23. -/
namespace Cryptopals.SchoofPsi19ClassicalStep0Chunk2

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_16 : (denote tenSquare).coeff 16 =
    (denote psi10 * denote psi10).coeff 16 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_17 : (denote tenSquare).coeff 17 =
    (denote psi10 * denote psi10).coeff 17 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_18 : (denote tenSquare).coeff 18 =
    (denote psi10 * denote psi10).coeff 18 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_19 : (denote tenSquare).coeff 19 =
    (denote psi10 * denote psi10).coeff 19 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_20 : (denote tenSquare).coeff 20 =
    (denote psi10 * denote psi10).coeff 20 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_21 : (denote tenSquare).coeff 21 =
    (denote psi10 * denote psi10).coeff 21 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_22 : (denote tenSquare).coeff 22 =
    (denote psi10 * denote psi10).coeff 22 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_23 : (denote tenSquare).coeff 23 =
    (denote psi10 * denote psi10).coeff 23 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep0Chunk2
