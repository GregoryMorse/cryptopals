import SchoofPsi13JacobianSource
import SchoofPsi13ScalarData
import SchoofPsi13ScalarSevenAddData

namespace Cryptopals.SchoofPsi13ScalarSevenAddStep18
open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13ScalarData
open Cryptopals.SchoofPsi13ScalarSevenAddData
set_option maxRecDepth 8192
set_option maxHeartbeats 0

theorem checked : pairMul r u1h2MinusX3 = rTimes := by
  apply Cryptopals.SchoofTorsionRing.Pair.ext <;> decide +kernel

end Cryptopals.SchoofPsi13ScalarSevenAddStep18
