import SchoofPsi17ClassicalStep11Chunk8

namespace Cryptopals.SchoofPsi17ClassicalStep11Chunk9

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_136 : (denote seventeenLeftCore).coeff 136 =
    (denote psi10 * denote eightCube).coeff 136 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_137 : (denote seventeenLeftCore).coeff 137 =
    (denote psi10 * denote eightCube).coeff 137 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

theorem coeff_138 : (denote seventeenLeftCore).coeff 138 =
    (denote psi10 * denote eightCube).coeff 138 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeftCore, psi10, eightCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep11Chunk9
