import SchoofPsi17ClassicalStep12Chunk9

namespace Cryptopals.SchoofPsi17ClassicalStep12Chunk10

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_144 : (denote seventeenLeft).coeff 144 =
    (denote seventeenLeftCore * denote psi2Square).coeff 144 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    seventeenLeft, seventeenLeftCore, psi2Square]
  decide

end Cryptopals.SchoofPsi17ClassicalStep12Chunk10
