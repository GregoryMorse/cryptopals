import SchoofPsi17ClassicalStep14Chunk6

namespace Cryptopals.SchoofPsi17ClassicalStep14Chunk7

open Cryptopals.SchoofPsi17ClassicalData
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Polynomial

set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem coeff_120 : (denote nineCube).coeff 120 =
    (denote nineSquare * denote psi9).coeff 120 := by
  simp [denote, Polynomial.coeff_mul,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_coeff_in_range,
    nineCube, nineSquare, psi9]
  decide

end Cryptopals.SchoofPsi17ClassicalStep14Chunk7
