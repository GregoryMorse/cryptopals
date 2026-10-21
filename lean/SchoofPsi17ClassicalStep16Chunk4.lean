import SchoofPsi17ClassicalStep16Chunk3

namespace Cryptopals.SchoofPsi17ClassicalStep16Chunk4

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote psi17).coeff 96 =
    (denote seventeenLeft - denote seventeenRight).coeff 96 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_97 : (denote psi17).coeff 97 =
    (denote seventeenLeft - denote seventeenRight).coeff 97 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_98 : (denote psi17).coeff 98 =
    (denote seventeenLeft - denote seventeenRight).coeff 98 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_99 : (denote psi17).coeff 99 =
    (denote seventeenLeft - denote seventeenRight).coeff 99 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_100 : (denote psi17).coeff 100 =
    (denote seventeenLeft - denote seventeenRight).coeff 100 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_101 : (denote psi17).coeff 101 =
    (denote seventeenLeft - denote seventeenRight).coeff 101 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_102 : (denote psi17).coeff 102 =
    (denote seventeenLeft - denote seventeenRight).coeff 102 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

theorem coeff_103 : (denote psi17).coeff 103 =
    (denote seventeenLeft - denote seventeenRight).coeff 103 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

end Cryptopals.SchoofPsi17ClassicalStep16Chunk4
