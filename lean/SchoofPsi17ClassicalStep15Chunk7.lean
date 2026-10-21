import SchoofPsi17ClassicalStep15Chunk6

namespace Cryptopals.SchoofPsi17ClassicalStep15Chunk7

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote seventeenRight).coeff 120 =
    (denote psi7 * denote nineCube).coeff 120 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_121 : (denote seventeenRight).coeff 121 =
    (denote psi7 * denote nineCube).coeff 121 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_122 : (denote seventeenRight).coeff 122 =
    (denote psi7 * denote nineCube).coeff 122 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_123 : (denote seventeenRight).coeff 123 =
    (denote psi7 * denote nineCube).coeff 123 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_124 : (denote seventeenRight).coeff 124 =
    (denote psi7 * denote nineCube).coeff 124 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_125 : (denote seventeenRight).coeff 125 =
    (denote psi7 * denote nineCube).coeff 125 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_126 : (denote seventeenRight).coeff 126 =
    (denote psi7 * denote nineCube).coeff 126 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_127 : (denote seventeenRight).coeff 127 =
    (denote psi7 * denote nineCube).coeff 127 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep15Chunk7
