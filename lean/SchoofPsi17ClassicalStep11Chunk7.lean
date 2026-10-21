import SchoofPsi17ClassicalStep11Chunk6

namespace Cryptopals.SchoofPsi17ClassicalStep11Chunk7

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote seventeenLeftCore).coeff 120 =
    (denote psi10 * denote eightCube).coeff 120 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_121 : (denote seventeenLeftCore).coeff 121 =
    (denote psi10 * denote eightCube).coeff 121 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_122 : (denote seventeenLeftCore).coeff 122 =
    (denote psi10 * denote eightCube).coeff 122 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_123 : (denote seventeenLeftCore).coeff 123 =
    (denote psi10 * denote eightCube).coeff 123 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_124 : (denote seventeenLeftCore).coeff 124 =
    (denote psi10 * denote eightCube).coeff 124 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_125 : (denote seventeenLeftCore).coeff 125 =
    (denote psi10 * denote eightCube).coeff 125 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_126 : (denote seventeenLeftCore).coeff 126 =
    (denote psi10 * denote eightCube).coeff 126 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_127 : (denote seventeenLeftCore).coeff 127 =
    (denote psi10 * denote eightCube).coeff 127 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep11Chunk7
