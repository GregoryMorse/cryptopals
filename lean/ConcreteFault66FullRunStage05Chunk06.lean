import ConcreteFault66Inference
import ConcreteFault66FullHashStage05

namespace Cryptopals.ConcreteFault66FullRunStage05
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage05
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op24_wire :
    encodeCurvePair (108362 • stage05_point) (1 • stage05_point) =
      op24Message := by
  decide +kernel
theorem op24_clear :
    faultOnCoefficients fault stage05_point 108362 1 = false := by
  simp only [faultOnCoefficients, fault, op24_wire,
    hashFault, op24_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op25_wire :
    encodeCurvePair (108363 • stage05_point) (108363 • stage05_point) =
      op25Message := by
  decide +kernel
theorem op25_clear :
    faultOnCoefficients fault stage05_point 108363 108363 = false := by
  simp only [faultOnCoefficients, fault, op25_wire,
    hashFault, op25_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op26_wire :
    encodeCurvePair (216726 • stage05_point) (216726 • stage05_point) =
      op26Message := by
  decide +kernel
theorem op26_clear :
    faultOnCoefficients fault stage05_point 216726 216726 = false := by
  simp only [faultOnCoefficients, fault, op26_wire,
    hashFault, op26_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op27_wire :
    encodeCurvePair (433452 • stage05_point) (1 • stage05_point) =
      op27Message := by
  decide +kernel
theorem op27_clear :
    faultOnCoefficients fault stage05_point 433452 1 = false := by
  simp only [faultOnCoefficients, fault, op27_wire,
    hashFault, op27_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage05
