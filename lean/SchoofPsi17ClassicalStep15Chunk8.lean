import SchoofPsi17ClassicalStep15Chunk7

namespace Cryptopals.SchoofPsi17ClassicalStep15Chunk8

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_128 : (denote seventeenRight).coeff 128 =
    (denote psi7 * denote nineCube).coeff 128 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_129 : (denote seventeenRight).coeff 129 =
    (denote psi7 * denote nineCube).coeff 129 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_130 : (denote seventeenRight).coeff 130 =
    (denote psi7 * denote nineCube).coeff 130 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_131 : (denote seventeenRight).coeff 131 =
    (denote psi7 * denote nineCube).coeff 131 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_132 : (denote seventeenRight).coeff 132 =
    (denote psi7 * denote nineCube).coeff 132 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_133 : (denote seventeenRight).coeff 133 =
    (denote psi7 * denote nineCube).coeff 133 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_134 : (denote seventeenRight).coeff 134 =
    (denote psi7 * denote nineCube).coeff 134 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_135 : (denote seventeenRight).coeff 135 =
    (denote psi7 * denote nineCube).coeff 135 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep15Chunk8
