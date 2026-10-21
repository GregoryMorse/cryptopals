import SchoofPsi19ClassicalStep5Chunk7

/-! Kernel-checked Ψ19 coefficient cells 64–71. -/
namespace Cryptopals.SchoofPsi19ClassicalStep5Chunk8

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_64 : (denote psi19).coeff 64 =
    (denote left - denote right).coeff 64 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_65 : (denote psi19).coeff 65 =
    (denote left - denote right).coeff 65 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_66 : (denote psi19).coeff 66 =
    (denote left - denote right).coeff 66 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_67 : (denote psi19).coeff 67 =
    (denote left - denote right).coeff 67 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_68 : (denote psi19).coeff 68 =
    (denote left - denote right).coeff 68 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_69 : (denote psi19).coeff 69 =
    (denote left - denote right).coeff 69 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_70 : (denote psi19).coeff 70 =
    (denote left - denote right).coeff 70 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_71 : (denote psi19).coeff 71 =
    (denote left - denote right).coeff 71 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep5Chunk8
