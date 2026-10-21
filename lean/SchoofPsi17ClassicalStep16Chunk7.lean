import SchoofPsi17ClassicalStep16Chunk6

namespace Cryptopals.SchoofPsi17ClassicalStep16Chunk7

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote psi17).coeff 120 =
    (denote seventeenLeft - denote seventeenRight).coeff 120 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_121 : (denote psi17).coeff 121 =
    (denote seventeenLeft - denote seventeenRight).coeff 121 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_122 : (denote psi17).coeff 122 =
    (denote seventeenLeft - denote seventeenRight).coeff 122 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_123 : (denote psi17).coeff 123 =
    (denote seventeenLeft - denote seventeenRight).coeff 123 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_124 : (denote psi17).coeff 124 =
    (denote seventeenLeft - denote seventeenRight).coeff 124 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_125 : (denote psi17).coeff 125 =
    (denote seventeenLeft - denote seventeenRight).coeff 125 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_126 : (denote psi17).coeff 126 =
    (denote seventeenLeft - denote seventeenRight).coeff 126 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_127 : (denote psi17).coeff 127 =
    (denote seventeenLeft - denote seventeenRight).coeff 127 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

end Cryptopals.SchoofPsi17ClassicalStep16Chunk7
