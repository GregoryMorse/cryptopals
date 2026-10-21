import SchoofPsi17ClassicalStep12Chunk4

namespace Cryptopals.SchoofPsi17ClassicalStep12Chunk5

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_104 : (denote seventeenLeft).coeff 104 =
    (denote seventeenLeftCore * denote psi2Square).coeff 104 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_105 : (denote seventeenLeft).coeff 105 =
    (denote seventeenLeftCore * denote psi2Square).coeff 105 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_106 : (denote seventeenLeft).coeff 106 =
    (denote seventeenLeftCore * denote psi2Square).coeff 106 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_107 : (denote seventeenLeft).coeff 107 =
    (denote seventeenLeftCore * denote psi2Square).coeff 107 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_108 : (denote seventeenLeft).coeff 108 =
    (denote seventeenLeftCore * denote psi2Square).coeff 108 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_109 : (denote seventeenLeft).coeff 109 =
    (denote seventeenLeftCore * denote psi2Square).coeff 109 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_110 : (denote seventeenLeft).coeff 110 =
    (denote seventeenLeftCore * denote psi2Square).coeff 110 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

theorem coeff_111 : (denote seventeenLeft).coeff 111 =
    (denote seventeenLeftCore * denote psi2Square).coeff 111 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

end Cryptopals.SchoofPsi17ClassicalStep12Chunk5
