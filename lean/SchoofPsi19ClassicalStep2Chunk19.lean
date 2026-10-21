import SchoofPsi19ClassicalStep2Chunk18

/-! Kernel-checked Ψ19 coefficient cells 152–159. -/
namespace Cryptopals.SchoofPsi19ClassicalStep2Chunk19

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_152 : (denote left).coeff 152 =
    (denote psi11 * denote nineCube).coeff 152 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_153 : (denote left).coeff 153 =
    (denote psi11 * denote nineCube).coeff 153 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_154 : (denote left).coeff 154 =
    (denote psi11 * denote nineCube).coeff 154 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_155 : (denote left).coeff 155 =
    (denote psi11 * denote nineCube).coeff 155 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_156 : (denote left).coeff 156 =
    (denote psi11 * denote nineCube).coeff 156 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_157 : (denote left).coeff 157 =
    (denote psi11 * denote nineCube).coeff 157 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_158 : (denote left).coeff 158 =
    (denote psi11 * denote nineCube).coeff 158 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_159 : (denote left).coeff 159 =
    (denote psi11 * denote nineCube).coeff 159 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep2Chunk19
