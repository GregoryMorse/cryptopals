import SchoofPsi19ClassicalStep2Chunk14

/-! Kernel-checked Ψ19 coefficient cells 120–127. -/
namespace Cryptopals.SchoofPsi19ClassicalStep2Chunk15

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote left).coeff 120 =
    (denote psi11 * denote nineCube).coeff 120 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_121 : (denote left).coeff 121 =
    (denote psi11 * denote nineCube).coeff 121 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_122 : (denote left).coeff 122 =
    (denote psi11 * denote nineCube).coeff 122 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_123 : (denote left).coeff 123 =
    (denote psi11 * denote nineCube).coeff 123 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_124 : (denote left).coeff 124 =
    (denote psi11 * denote nineCube).coeff 124 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_125 : (denote left).coeff 125 =
    (denote psi11 * denote nineCube).coeff 125 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_126 : (denote left).coeff 126 =
    (denote psi11 * denote nineCube).coeff 126 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_127 : (denote left).coeff 127 =
    (denote psi11 * denote nineCube).coeff 127 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep2Chunk15
