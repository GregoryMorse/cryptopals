import SchoofPsi19ClassicalStep4Chunk10

/-! Kernel-checked Ψ19 coefficient cells 88–95. -/
namespace Cryptopals.SchoofPsi19ClassicalStep4Chunk11

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_88 : (denote right).coeff 88 =
    (denote rightCore * denote psi2Square).coeff 88 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_89 : (denote right).coeff 89 =
    (denote rightCore * denote psi2Square).coeff 89 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_90 : (denote right).coeff 90 =
    (denote rightCore * denote psi2Square).coeff 90 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_91 : (denote right).coeff 91 =
    (denote rightCore * denote psi2Square).coeff 91 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_92 : (denote right).coeff 92 =
    (denote rightCore * denote psi2Square).coeff 92 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_93 : (denote right).coeff 93 =
    (denote rightCore * denote psi2Square).coeff 93 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_94 : (denote right).coeff 94 =
    (denote rightCore * denote psi2Square).coeff 94 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_95 : (denote right).coeff 95 =
    (denote rightCore * denote psi2Square).coeff 95 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep4Chunk11
