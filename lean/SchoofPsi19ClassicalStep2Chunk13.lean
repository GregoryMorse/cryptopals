import SchoofPsi19ClassicalStep2Chunk12

/-! Kernel-checked Ψ19 coefficient cells 104–111. -/
namespace Cryptopals.SchoofPsi19ClassicalStep2Chunk13

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_104 : (denote left).coeff 104 =
    (denote psi11 * denote nineCube).coeff 104 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_105 : (denote left).coeff 105 =
    (denote psi11 * denote nineCube).coeff 105 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_106 : (denote left).coeff 106 =
    (denote psi11 * denote nineCube).coeff 106 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_107 : (denote left).coeff 107 =
    (denote psi11 * denote nineCube).coeff 107 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_108 : (denote left).coeff 108 =
    (denote psi11 * denote nineCube).coeff 108 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_109 : (denote left).coeff 109 =
    (denote psi11 * denote nineCube).coeff 109 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_110 : (denote left).coeff 110 =
    (denote psi11 * denote nineCube).coeff 110 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

theorem coeff_111 : (denote left).coeff 111 =
    (denote psi11 * denote nineCube).coeff 111 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    left, psi11, nineCube] <;> decide

end Cryptopals.SchoofPsi19ClassicalStep2Chunk13
