import SchoofPsi19ClassicalStep2Chunk3

/-! Kernel-checked Ψ19 coefficient cells 32–39. -/
namespace Cryptopals.SchoofPsi19ClassicalStep2Chunk4

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_32 : (denote left).coeff 32 =
    (denote psi11 * denote nineCube).coeff 32 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_33 : (denote left).coeff 33 =
    (denote psi11 * denote nineCube).coeff 33 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_34 : (denote left).coeff 34 =
    (denote psi11 * denote nineCube).coeff 34 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_35 : (denote left).coeff 35 =
    (denote psi11 * denote nineCube).coeff 35 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_36 : (denote left).coeff 36 =
    (denote psi11 * denote nineCube).coeff 36 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_37 : (denote left).coeff 37 =
    (denote psi11 * denote nineCube).coeff 37 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_38 : (denote left).coeff 38 =
    (denote psi11 * denote nineCube).coeff 38 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_39 : (denote left).coeff 39 =
    (denote psi11 * denote nineCube).coeff 39 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep2Chunk4
