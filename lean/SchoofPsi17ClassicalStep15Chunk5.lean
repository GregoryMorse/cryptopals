import SchoofPsi17ClassicalStep15Chunk4

namespace Cryptopals.SchoofPsi17ClassicalStep15Chunk5

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_104 : (denote seventeenRight).coeff 104 =
    (denote psi7 * denote nineCube).coeff 104 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_105 : (denote seventeenRight).coeff 105 =
    (denote psi7 * denote nineCube).coeff 105 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_106 : (denote seventeenRight).coeff 106 =
    (denote psi7 * denote nineCube).coeff 106 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_107 : (denote seventeenRight).coeff 107 =
    (denote psi7 * denote nineCube).coeff 107 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_108 : (denote seventeenRight).coeff 108 =
    (denote psi7 * denote nineCube).coeff 108 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_109 : (denote seventeenRight).coeff 109 =
    (denote psi7 * denote nineCube).coeff 109 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_110 : (denote seventeenRight).coeff 110 =
    (denote psi7 * denote nineCube).coeff 110 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

theorem coeff_111 : (denote seventeenRight).coeff 111 =
    (denote psi7 * denote nineCube).coeff 111 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep15Chunk5
