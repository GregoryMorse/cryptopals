import SchoofPsi17ClassicalStep11Chunk3

namespace Cryptopals.SchoofPsi17ClassicalStep11Chunk4

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_96 : (denote seventeenLeftCore).coeff 96 =
    (denote psi10 * denote eightCube).coeff 96 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_97 : (denote seventeenLeftCore).coeff 97 =
    (denote psi10 * denote eightCube).coeff 97 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_98 : (denote seventeenLeftCore).coeff 98 =
    (denote psi10 * denote eightCube).coeff 98 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_99 : (denote seventeenLeftCore).coeff 99 =
    (denote psi10 * denote eightCube).coeff 99 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_100 : (denote seventeenLeftCore).coeff 100 =
    (denote psi10 * denote eightCube).coeff 100 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_101 : (denote seventeenLeftCore).coeff 101 =
    (denote psi10 * denote eightCube).coeff 101 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_102 : (denote seventeenLeftCore).coeff 102 =
    (denote psi10 * denote eightCube).coeff 102 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_103 : (denote seventeenLeftCore).coeff 103 =
    (denote psi10 * denote eightCube).coeff 103 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep11Chunk4
