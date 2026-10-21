import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep15
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 8 Cryptopals.SchoofPsi17FourDoubleData.yyyy = Cryptopals.SchoofPsi17FourDoubleData.eightYYYY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep15
