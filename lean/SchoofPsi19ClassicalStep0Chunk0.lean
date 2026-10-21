import SchoofPsi19ClassicalData

/-! Kernel-checked Ψ19 coefficient cells 0–7. -/
namespace Cryptopals.SchoofPsi19ClassicalStep0Chunk0

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_0 : (denote tenSquare).coeff 0 =
    (denote psi10 * denote psi10).coeff 0 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_1 : (denote tenSquare).coeff 1 =
    (denote psi10 * denote psi10).coeff 1 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_2 : (denote tenSquare).coeff 2 =
    (denote psi10 * denote psi10).coeff 2 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_3 : (denote tenSquare).coeff 3 =
    (denote psi10 * denote psi10).coeff 3 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_4 : (denote tenSquare).coeff 4 =
    (denote psi10 * denote psi10).coeff 4 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_5 : (denote tenSquare).coeff 5 =
    (denote psi10 * denote psi10).coeff 5 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_6 : (denote tenSquare).coeff 6 =
    (denote psi10 * denote psi10).coeff 6 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

theorem coeff_7 : (denote tenSquare).coeff 7 =
    (denote psi10 * denote psi10).coeff 7 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    tenSquare, psi10, psi10] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep0Chunk0
