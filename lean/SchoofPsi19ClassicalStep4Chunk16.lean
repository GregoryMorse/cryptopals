import SchoofPsi19ClassicalStep4Chunk15

/-! Kernel-checked Ψ19 coefficient cells 128–135. -/
namespace Cryptopals.SchoofPsi19ClassicalStep4Chunk16

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_128 : (denote right).coeff 128 =
    (denote rightCore * denote psi2Square).coeff 128 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_129 : (denote right).coeff 129 =
    (denote rightCore * denote psi2Square).coeff 129 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_130 : (denote right).coeff 130 =
    (denote rightCore * denote psi2Square).coeff 130 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_131 : (denote right).coeff 131 =
    (denote rightCore * denote psi2Square).coeff 131 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_132 : (denote right).coeff 132 =
    (denote rightCore * denote psi2Square).coeff 132 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_133 : (denote right).coeff 133 =
    (denote rightCore * denote psi2Square).coeff 133 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_134 : (denote right).coeff 134 =
    (denote rightCore * denote psi2Square).coeff 134 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_135 : (denote right).coeff 135 =
    (denote rightCore * denote psi2Square).coeff 135 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep4Chunk16
