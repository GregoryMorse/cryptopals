import SchoofPsi19ClassicalStep4Chunk11

/-! Kernel-checked Ψ19 coefficient cells 96–103. -/
namespace Cryptopals.SchoofPsi19ClassicalStep4Chunk12

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote right).coeff 96 =
    (denote rightCore * denote psi2Square).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_97 : (denote right).coeff 97 =
    (denote rightCore * denote psi2Square).coeff 97 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_98 : (denote right).coeff 98 =
    (denote rightCore * denote psi2Square).coeff 98 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_99 : (denote right).coeff 99 =
    (denote rightCore * denote psi2Square).coeff 99 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_100 : (denote right).coeff 100 =
    (denote rightCore * denote psi2Square).coeff 100 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_101 : (denote right).coeff 101 =
    (denote rightCore * denote psi2Square).coeff 101 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_102 : (denote right).coeff 102 =
    (denote rightCore * denote psi2Square).coeff 102 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

theorem coeff_103 : (denote right).coeff 103 =
    (denote rightCore * denote psi2Square).coeff 103 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    right, rightCore, psi2Square] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep4Chunk12
