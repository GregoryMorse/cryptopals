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
theorem op20_wire :
    encodeCurvePair (13545 • stage07_point) (13545 • stage07_point) =
      op20Message := by
  decide +kernel
theorem op20_clear :
    faultOnCoefficients fault stage07_point 13545 13545 = false := by
  simp only [faultOnCoefficients, fault, op20_wire,
    hashFault, op20_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op21_wire :
    encodeCurvePair (27090 • stage07_point) (27090 • stage07_point) =
      op21Message := by
  decide +kernel
theorem op21_clear :
    faultOnCoefficients fault stage07_point 27090 27090 = false := by
  simp only [faultOnCoefficients, fault, op21_wire,
    hashFault, op21_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op22_wire :
    encodeCurvePair (54180 • stage07_point) (1 • stage07_point) =
      op22Message := by
  decide +kernel
theorem op22_clear :
    faultOnCoefficients fault stage07_point 54180 1 = false := by
  simp only [faultOnCoefficients, fault, op22_wire,
    hashFault, op22_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op23_wire :
    encodeCurvePair (54181 • stage07_point) (54181 • stage07_point) =
      op23Message := by
  decide +kernel
theorem op23_clear :
    faultOnCoefficients fault stage07_point 54181 54181 = false := by
  simp only [faultOnCoefficients, fault, op23_wire,
    hashFault, op23_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage07
