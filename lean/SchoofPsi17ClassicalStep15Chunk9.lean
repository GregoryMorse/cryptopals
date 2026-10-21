import SchoofPsi17ClassicalStep15Chunk8

namespace Cryptopals.SchoofPsi17ClassicalStep15Chunk9

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_136 : (denote seventeenRight).coeff 136 =
    (denote psi7 * denote nineCube).coeff 136 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_137 : (denote seventeenRight).coeff 137 =
    (denote psi7 * denote nineCube).coeff 137 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_138 : (denote seventeenRight).coeff 138 =
    (denote psi7 * denote nineCube).coeff 138 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_139 : (denote seventeenRight).coeff 139 =
    (denote psi7 * denote nineCube).coeff 139 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_140 : (denote seventeenRight).coeff 140 =
    (denote psi7 * denote nineCube).coeff 140 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_141 : (denote seventeenRight).coeff 141 =
    (denote psi7 * denote nineCube).coeff 141 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_142 : (denote seventeenRight).coeff 142 =
    (denote psi7 * denote nineCube).coeff 142 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_143 : (denote seventeenRight).coeff 143 =
    (denote psi7 * denote nineCube).coeff 143 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep15Chunk9
