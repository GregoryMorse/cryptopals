import SchoofPsi17ClassicalStep12Chunk7

namespace Cryptopals.SchoofPsi17ClassicalStep12Chunk8

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_128 : (denote seventeenLeft).coeff 128 =
    (denote seventeenLeftCore * denote psi2Square).coeff 128 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_129 : (denote seventeenLeft).coeff 129 =
    (denote seventeenLeftCore * denote psi2Square).coeff 129 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_130 : (denote seventeenLeft).coeff 130 =
    (denote seventeenLeftCore * denote psi2Square).coeff 130 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_131 : (denote seventeenLeft).coeff 131 =
    (denote seventeenLeftCore * denote psi2Square).coeff 131 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_132 : (denote seventeenLeft).coeff 132 =
    (denote seventeenLeftCore * denote psi2Square).coeff 132 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_133 : (denote seventeenLeft).coeff 133 =
    (denote seventeenLeftCore * denote psi2Square).coeff 133 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_134 : (denote seventeenLeft).coeff 134 =
    (denote seventeenLeftCore * denote psi2Square).coeff 134 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_135 : (denote seventeenLeft).coeff 135 =
    (denote seventeenLeftCore * denote psi2Square).coeff 135 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

end Cryptopals.SchoofPsi17ClassicalStep12Chunk8
