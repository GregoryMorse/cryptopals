import SchoofPsi17ClassicalStep12Chunk6

namespace Cryptopals.SchoofPsi17ClassicalStep12Chunk7

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote seventeenLeft).coeff 120 =
    (denote seventeenLeftCore * denote psi2Square).coeff 120 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_121 : (denote seventeenLeft).coeff 121 =
    (denote seventeenLeftCore * denote psi2Square).coeff 121 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_122 : (denote seventeenLeft).coeff 122 =
    (denote seventeenLeftCore * denote psi2Square).coeff 122 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_123 : (denote seventeenLeft).coeff 123 =
    (denote seventeenLeftCore * denote psi2Square).coeff 123 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_124 : (denote seventeenLeft).coeff 124 =
    (denote seventeenLeftCore * denote psi2Square).coeff 124 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_125 : (denote seventeenLeft).coeff 125 =
    (denote seventeenLeftCore * denote psi2Square).coeff 125 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_126 : (denote seventeenLeft).coeff 126 =
    (denote seventeenLeftCore * denote psi2Square).coeff 126 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_127 : (denote seventeenLeft).coeff 127 =
    (denote seventeenLeftCore * denote psi2Square).coeff 127 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

end Cryptopals.SchoofPsi17ClassicalStep12Chunk7
