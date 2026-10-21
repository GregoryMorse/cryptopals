import SchoofPsi19ClassicalStep5Chunk3

/-! Kernel-checked Ψ19 coefficient cells 32–39. -/
namespace Cryptopals.SchoofPsi19ClassicalStep5Chunk4

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_32 : (denote psi19).coeff 32 =
    (denote left - denote right).coeff 32 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_33 : (denote psi19).coeff 33 =
    (denote left - denote right).coeff 33 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_34 : (denote psi19).coeff 34 =
    (denote left - denote right).coeff 34 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_35 : (denote psi19).coeff 35 =
    (denote left - denote right).coeff 35 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_36 : (denote psi19).coeff 36 =
    (denote left - denote right).coeff 36 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_37 : (denote psi19).coeff 37 =
    (denote left - denote right).coeff 37 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_38 : (denote psi19).coeff 38 =
    (denote left - denote right).coeff 38 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_39 : (denote psi19).coeff 39 =
    (denote left - denote right).coeff 39 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep5Chunk4
