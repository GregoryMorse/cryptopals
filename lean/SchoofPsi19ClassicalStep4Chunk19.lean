import SchoofPsi19ClassicalStep4Chunk18

/-! Kernel-checked Ψ19 coefficient cells 152–159. -/
namespace Cryptopals.SchoofPsi19ClassicalStep4Chunk19

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_152 : (denote right).coeff 152 =
    (denote rightCore * denote psi2Square).coeff 152 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_153 : (denote right).coeff 153 =
    (denote rightCore * denote psi2Square).coeff 153 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_154 : (denote right).coeff 154 =
    (denote rightCore * denote psi2Square).coeff 154 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_155 : (denote right).coeff 155 =
    (denote rightCore * denote psi2Square).coeff 155 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_156 : (denote right).coeff 156 =
    (denote rightCore * denote psi2Square).coeff 156 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_157 : (denote right).coeff 157 =
    (denote rightCore * denote psi2Square).coeff 157 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_158 : (denote right).coeff 158 =
    (denote rightCore * denote psi2Square).coeff 158 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_159 : (denote right).coeff 159 =
    (denote rightCore * denote psi2Square).coeff 159 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep4Chunk19
