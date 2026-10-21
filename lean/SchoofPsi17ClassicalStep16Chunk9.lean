import SchoofPsi17ClassicalStep16Chunk8

namespace Cryptopals.SchoofPsi17ClassicalStep16Chunk9

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_136 : (denote psi17).coeff 136 =
    (denote seventeenLeft - denote seventeenRight).coeff 136 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_137 : (denote psi17).coeff 137 =
    (denote seventeenLeft - denote seventeenRight).coeff 137 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_138 : (denote psi17).coeff 138 =
    (denote seventeenLeft - denote seventeenRight).coeff 138 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_139 : (denote psi17).coeff 139 =
    (denote seventeenLeft - denote seventeenRight).coeff 139 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_140 : (denote psi17).coeff 140 =
    (denote seventeenLeft - denote seventeenRight).coeff 140 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_141 : (denote psi17).coeff 141 =
    (denote seventeenLeft - denote seventeenRight).coeff 141 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_142 : (denote psi17).coeff 142 =
    (denote seventeenLeft - denote seventeenRight).coeff 142 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_143 : (denote psi17).coeff 143 =
    (denote seventeenLeft - denote seventeenRight).coeff 143 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]

end Cryptopals.SchoofPsi17ClassicalStep16Chunk9
