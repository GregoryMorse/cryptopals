import SchoofPsi17ClassicalStep12Chunk3

namespace Cryptopals.SchoofPsi17ClassicalStep12Chunk4

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote seventeenLeft).coeff 96 =
    (denote seventeenLeftCore * denote psi2Square).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_97 : (denote seventeenLeft).coeff 97 =
    (denote seventeenLeftCore * denote psi2Square).coeff 97 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_98 : (denote seventeenLeft).coeff 98 =
    (denote seventeenLeftCore * denote psi2Square).coeff 98 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_99 : (denote seventeenLeft).coeff 99 =
    (denote seventeenLeftCore * denote psi2Square).coeff 99 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_100 : (denote seventeenLeft).coeff 100 =
    (denote seventeenLeftCore * denote psi2Square).coeff 100 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_101 : (denote seventeenLeft).coeff 101 =
    (denote seventeenLeftCore * denote psi2Square).coeff 101 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_102 : (denote seventeenLeft).coeff 102 =
    (denote seventeenLeftCore * denote psi2Square).coeff 102 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_103 : (denote seventeenLeft).coeff 103 =
    (denote seventeenLeftCore * denote psi2Square).coeff 103 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

end Cryptopals.SchoofPsi17ClassicalStep12Chunk4
