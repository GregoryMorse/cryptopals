import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep13
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairSub Cryptopals.SchoofPsi17FourDoubleData.s Cryptopals.SchoofPsi17FourDoubleData.x3 = Cryptopals.SchoofPsi17FourDoubleData.sx3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep13
