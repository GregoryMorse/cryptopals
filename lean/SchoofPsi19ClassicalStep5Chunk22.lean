import SchoofPsi19ClassicalStep5Chunk21

/-! Kernel-checked Ψ19 coefficient cells 176–180. -/
namespace Cryptopals.SchoofPsi19ClassicalStep5Chunk22

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_176 : (denote psi19).coeff 176 =
    (denote left - denote right).coeff 176 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_177 : (denote psi19).coeff 177 =
    (denote left - denote right).coeff 177 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_178 : (denote psi19).coeff 178 =
    (denote left - denote right).coeff 178 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_179 : (denote psi19).coeff 179 =
    (denote left - denote right).coeff 179 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

theorem coeff_180 : (denote psi19).coeff 180 =
    (denote left - denote right).coeff 180 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi19, left, right] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep5Chunk22
