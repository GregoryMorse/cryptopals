import SchoofPsi19ClassicalStep2Chunk7

/-! Kernel-checked Ψ19 coefficient cells 64–71. -/
namespace Cryptopals.SchoofPsi19ClassicalStep2Chunk8

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_64 : (denote left).coeff 64 =
    (denote psi11 * denote nineCube).coeff 64 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_65 : (denote left).coeff 65 =
    (denote psi11 * denote nineCube).coeff 65 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_66 : (denote left).coeff 66 =
    (denote psi11 * denote nineCube).coeff 66 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_67 : (denote left).coeff 67 =
    (denote psi11 * denote nineCube).coeff 67 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_68 : (denote left).coeff 68 =
    (denote psi11 * denote nineCube).coeff 68 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_69 : (denote left).coeff 69 =
    (denote psi11 * denote nineCube).coeff 69 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_70 : (denote left).coeff 70 =
    (denote psi11 * denote nineCube).coeff 70 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_71 : (denote left).coeff 71 =
    (denote psi11 * denote nineCube).coeff 71 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep2Chunk8
