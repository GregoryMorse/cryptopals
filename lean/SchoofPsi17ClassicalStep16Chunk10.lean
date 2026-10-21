import SchoofPsi17ClassicalStep16Chunk9

namespace Cryptopals.SchoofPsi17ClassicalStep16Chunk10

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_144 : (denote psi17).coeff 144 =
    (denote seventeenLeft - denote seventeenRight).coeff 144 := by
  simp [denote, Polynomial.coeff_sub,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    psi17, seventeenLeft, seventeenRight]
  decide

end Cryptopals.SchoofPsi17ClassicalStep16Chunk10
