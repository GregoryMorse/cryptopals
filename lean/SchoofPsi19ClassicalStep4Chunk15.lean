import SchoofPsi19ClassicalStep4Chunk14

/-! Kernel-checked Ψ19 coefficient cells 120–127. -/
namespace Cryptopals.SchoofPsi19ClassicalStep4Chunk15

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote right).coeff 120 =
    (denote rightCore * denote psi2Square).coeff 120 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_121 : (denote right).coeff 121 =
    (denote rightCore * denote psi2Square).coeff 121 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_122 : (denote right).coeff 122 =
    (denote rightCore * denote psi2Square).coeff 122 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_123 : (denote right).coeff 123 =
    (denote rightCore * denote psi2Square).coeff 123 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_124 : (denote right).coeff 124 =
    (denote rightCore * denote psi2Square).coeff 124 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_125 : (denote right).coeff 125 =
    (denote rightCore * denote psi2Square).coeff 125 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_126 : (denote right).coeff 126 =
    (denote rightCore * denote psi2Square).coeff 126 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_127 : (denote right).coeff 127 =
    (denote rightCore * denote psi2Square).coeff 127 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep4Chunk15
