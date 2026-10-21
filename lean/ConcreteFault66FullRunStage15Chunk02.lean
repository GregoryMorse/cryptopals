import ConcreteFault66Inference
import ConcreteFault66FullHashStage15

namespace Cryptopals.ConcreteFault66FullRunStage15
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage15
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op08_wire :
    encodeCurvePair (104 • stage15_point) (1 • stage15_point) =
      op08Message := by
  decide +kernel
theorem op08_clear :
    faultOnCoefficients fault stage15_point 104 1 = false := by
  simp only [faultOnCoefficients, fault, op08_wire,
    hashFault, op08_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op09_wire :
    encodeCurvePair (105 • stage15_point) (105 • stage15_point) =
      op09Message := by
  decide +kernel
theorem op09_clear :
    faultOnCoefficients fault stage15_point 105 105 = false := by
  simp only [faultOnCoefficients, fault, op09_wire,
    hashFault, op09_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op10_wire :
    encodeCurvePair (210 • stage15_point) (1 • stage15_point) =
      op10Message := by
  decide +kernel
theorem op10_clear :
    faultOnCoefficients fault stage15_point 210 1 = false := by
  simp only [faultOnCoefficients, fault, op10_wire,
    hashFault, op10_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op11_wire :
    encodeCurvePair (211 • stage15_point) (211 • stage15_point) =
      op11Message := by
  decide +kernel
theorem op11_clear :
    faultOnCoefficients fault stage15_point 211 211 = false := by
  simp only [faultOnCoefficients, fault, op11_wire,
    hashFault, op11_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage15
