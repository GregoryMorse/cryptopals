import ConcreteFault66Inference
import ConcreteFault66FullHashStage07

namespace Cryptopals.ConcreteFault66FullRunStage07
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage07
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op48_wire :
    encodeCurvePair (1775426510 • stage07_point) (1775426510 • stage07_point) =
      op48Message := by
  decide +kernel
theorem op48_clear :
    faultOnCoefficients fault stage07_point 1775426510 1775426510 = false := by
  simp only [faultOnCoefficients, fault, op48_wire,
    hashFault, op48_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op49_wire :
    encodeCurvePair (3550853020 • stage07_point) (1 • stage07_point) =
      op49Message := by
  decide +kernel
theorem op49_clear :
    faultOnCoefficients fault stage07_point 3550853020 1 = false := by
  simp only [faultOnCoefficients, fault, op49_wire,
    hashFault, op49_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage07
