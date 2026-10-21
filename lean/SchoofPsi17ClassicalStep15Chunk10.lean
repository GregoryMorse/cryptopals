import SchoofPsi17ClassicalStep15Chunk9

namespace Cryptopals.SchoofPsi17ClassicalStep15Chunk10

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_144 : (denote seventeenRight).coeff 144 =
    (denote psi7 * denote nineCube).coeff 144 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenRight, psi7, nineCube]
  decide

end Cryptopals.SchoofPsi17ClassicalStep15Chunk10
