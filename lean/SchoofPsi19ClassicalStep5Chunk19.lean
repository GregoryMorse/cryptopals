import SchoofPsi19ClassicalStep5Chunk18

/-! Kernel-checked Ψ19 coefficient cells 152–159. -/
namespace Cryptopals.SchoofPsi19ClassicalStep5Chunk19

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_152 : (denote psi19).coeff 152 =
    (denote left - denote right).coeff 152 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_153 : (denote psi19).coeff 153 =
    (denote left - denote right).coeff 153 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_154 : (denote psi19).coeff 154 =
    (denote left - denote right).coeff 154 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_155 : (denote psi19).coeff 155 =
    (denote left - denote right).coeff 155 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_156 : (denote psi19).coeff 156 =
    (denote left - denote right).coeff 156 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_157 : (denote psi19).coeff 157 =
    (denote left - denote right).coeff 157 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_158 : (denote psi19).coeff 158 =
    (denote left - denote right).coeff 158 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_159 : (denote psi19).coeff 159 =
    (denote left - denote right).coeff 159 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep5Chunk19
