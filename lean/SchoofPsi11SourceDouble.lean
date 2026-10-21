import SchoofPsi11JacobianSource
import SchoofPsi11SourceData

namespace Cryptopals.SchoofPsi11SourceDouble
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem origin_double_x :
    (Cryptopals.SchoofPsi11JacobianSource.sourceDouble
      Cryptopals.SchoofPsi11JacobianSource.curveA
      Cryptopals.SchoofPsi11JacobianSource.origin).x =
      Cryptopals.SchoofPsi11SourceData.twoX := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem origin_double_y :
    (Cryptopals.SchoofPsi11JacobianSource.sourceDouble
      Cryptopals.SchoofPsi11JacobianSource.curveA
      Cryptopals.SchoofPsi11JacobianSource.origin).y =
      Cryptopals.SchoofPsi11SourceData.twoY := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem origin_double_z :
    (Cryptopals.SchoofPsi11JacobianSource.sourceDouble
      Cryptopals.SchoofPsi11JacobianSource.curveA
      Cryptopals.SchoofPsi11JacobianSource.origin).z =
      Cryptopals.SchoofPsi11SourceData.twoZ := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

theorem matches_two :
    Cryptopals.SchoofPsi11JacobianSource.sourceDouble
      Cryptopals.SchoofPsi11JacobianSource.curveA
      Cryptopals.SchoofPsi11JacobianSource.origin =
    Cryptopals.SchoofPsi11JacobianSource.two := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact origin_double_x
  · exact origin_double_y
  · exact origin_double_z


end Cryptopals.SchoofPsi11SourceDouble
