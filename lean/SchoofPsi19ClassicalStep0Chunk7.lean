import SchoofPsi19ClassicalStep0Chunk6

/-! Kernel-checked Ψ19 coefficient cells 56–63. -/
namespace Cryptopals.SchoofPsi19ClassicalStep0Chunk7

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_56 : (denote tenSquare).coeff 56 =
    (denote psi10 * denote psi10).coeff 56 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_57 : (denote tenSquare).coeff 57 =
    (denote psi10 * denote psi10).coeff 57 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_58 : (denote tenSquare).coeff 58 =
    (denote psi10 * denote psi10).coeff 58 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_59 : (denote tenSquare).coeff 59 =
    (denote psi10 * denote psi10).coeff 59 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_60 : (denote tenSquare).coeff 60 =
    (denote psi10 * denote psi10).coeff 60 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_61 : (denote tenSquare).coeff 61 =
    (denote psi10 * denote psi10).coeff 61 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_62 : (denote tenSquare).coeff 62 =
    (denote psi10 * denote psi10).coeff 62 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_63 : (denote tenSquare).coeff 63 =
    (denote psi10 * denote psi10).coeff 63 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep0Chunk7
