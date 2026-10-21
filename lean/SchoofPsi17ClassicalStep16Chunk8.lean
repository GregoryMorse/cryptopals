import SchoofPsi17ClassicalStep16Chunk7

namespace Cryptopals.SchoofPsi17ClassicalStep16Chunk8

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_128 : (denote psi17).coeff 128 =
    (denote seventeenLeft - denote seventeenRight).coeff 128 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_129 : (denote psi17).coeff 129 =
    (denote seventeenLeft - denote seventeenRight).coeff 129 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_130 : (denote psi17).coeff 130 =
    (denote seventeenLeft - denote seventeenRight).coeff 130 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_131 : (denote psi17).coeff 131 =
    (denote seventeenLeft - denote seventeenRight).coeff 131 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_132 : (denote psi17).coeff 132 =
    (denote seventeenLeft - denote seventeenRight).coeff 132 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_133 : (denote psi17).coeff 133 =
    (denote seventeenLeft - denote seventeenRight).coeff 133 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_134 : (denote psi17).coeff 134 =
    (denote seventeenLeft - denote seventeenRight).coeff 134 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_135 : (denote psi17).coeff 135 =
    (denote seventeenLeft - denote seventeenRight).coeff 135 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

end Cryptopals.SchoofPsi17ClassicalStep16Chunk8
