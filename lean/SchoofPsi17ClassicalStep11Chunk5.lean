import SchoofPsi17ClassicalStep11Chunk4

namespace Cryptopals.SchoofPsi17ClassicalStep11Chunk5

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_104 : (denote seventeenLeftCore).coeff 104 =
    (denote psi10 * denote eightCube).coeff 104 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_105 : (denote seventeenLeftCore).coeff 105 =
    (denote psi10 * denote eightCube).coeff 105 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_106 : (denote seventeenLeftCore).coeff 106 =
    (denote psi10 * denote eightCube).coeff 106 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_107 : (denote seventeenLeftCore).coeff 107 =
    (denote psi10 * denote eightCube).coeff 107 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_108 : (denote seventeenLeftCore).coeff 108 =
    (denote psi10 * denote eightCube).coeff 108 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_109 : (denote seventeenLeftCore).coeff 109 =
    (denote psi10 * denote eightCube).coeff 109 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_110 : (denote seventeenLeftCore).coeff 110 =
    (denote psi10 * denote eightCube).coeff 110 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_111 : (denote seventeenLeftCore).coeff 111 =
    (denote psi10 * denote eightCube).coeff 111 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep11Chunk5
