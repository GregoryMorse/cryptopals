import SchoofPsi17FourDoubleData

namespace Cryptopals.SchoofPsi17FourDoubleStep18
set_option maxRecDepth 32768
set_option maxHeartbeats 0

theorem checked : Cryptopals.SchoofPsi17JacobianSource.pairScale 2 Cryptopals.SchoofPsi17FourDoubleData.yz = Cryptopals.SchoofPsi17FourDoubleData.z3 := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi17FourDoubleStep18
