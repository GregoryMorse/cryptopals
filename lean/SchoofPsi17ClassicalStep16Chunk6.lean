import SchoofPsi17ClassicalStep16Chunk5

namespace Cryptopals.SchoofPsi17ClassicalStep16Chunk6

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_112 : (denote psi17).coeff 112 =
    (denote seventeenLeft - denote seventeenRight).coeff 112 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_113 : (denote psi17).coeff 113 =
    (denote seventeenLeft - denote seventeenRight).coeff 113 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_114 : (denote psi17).coeff 114 =
    (denote seventeenLeft - denote seventeenRight).coeff 114 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_115 : (denote psi17).coeff 115 =
    (denote seventeenLeft - denote seventeenRight).coeff 115 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_116 : (denote psi17).coeff 116 =
    (denote seventeenLeft - denote seventeenRight).coeff 116 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_117 : (denote psi17).coeff 117 =
    (denote seventeenLeft - denote seventeenRight).coeff 117 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_118 : (denote psi17).coeff 118 =
    (denote seventeenLeft - denote seventeenRight).coeff 118 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_119 : (denote psi17).coeff 119 =
    (denote seventeenLeft - denote seventeenRight).coeff 119 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

end Cryptopals.SchoofPsi17ClassicalStep16Chunk6
