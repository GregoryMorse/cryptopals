import SchoofPsi17ClassicalStep11Chunk7

namespace Cryptopals.SchoofPsi17ClassicalStep11Chunk8

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_128 : (denote seventeenLeftCore).coeff 128 =
    (denote psi10 * denote eightCube).coeff 128 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_129 : (denote seventeenLeftCore).coeff 129 =
    (denote psi10 * denote eightCube).coeff 129 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_130 : (denote seventeenLeftCore).coeff 130 =
    (denote psi10 * denote eightCube).coeff 130 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_131 : (denote seventeenLeftCore).coeff 131 =
    (denote psi10 * denote eightCube).coeff 131 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_132 : (denote seventeenLeftCore).coeff 132 =
    (denote psi10 * denote eightCube).coeff 132 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_133 : (denote seventeenLeftCore).coeff 133 =
    (denote psi10 * denote eightCube).coeff 133 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_134 : (denote seventeenLeftCore).coeff 134 =
    (denote psi10 * denote eightCube).coeff 134 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_135 : (denote seventeenLeftCore).coeff 135 =
    (denote psi10 * denote eightCube).coeff 135 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep11Chunk8
