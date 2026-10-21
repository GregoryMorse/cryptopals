import SchoofPsi19ClassicalStep5Chunk14

/-! Kernel-checked Ψ19 coefficient cells 120–127. -/
namespace Cryptopals.SchoofPsi19ClassicalStep5Chunk15

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote psi19).coeff 120 =
    (denote left - denote right).coeff 120 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_121 : (denote psi19).coeff 121 =
    (denote left - denote right).coeff 121 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_122 : (denote psi19).coeff 122 =
    (denote left - denote right).coeff 122 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_123 : (denote psi19).coeff 123 =
    (denote left - denote right).coeff 123 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_124 : (denote psi19).coeff 124 =
    (denote left - denote right).coeff 124 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_125 : (denote psi19).coeff 125 =
    (denote left - denote right).coeff 125 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_126 : (denote psi19).coeff 126 =
    (denote left - denote right).coeff 126 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_127 : (denote psi19).coeff 127 =
    (denote left - denote right).coeff 127 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep5Chunk15
