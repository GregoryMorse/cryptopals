import ConcreteFault66Inference
import ConcreteFault66FullHashStage10

namespace Cryptopals.ConcreteFault66FullRunStage10
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage10
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op00_wire :
    encodeCurvePair (1 • stage10_point) (1 • stage10_point) =
      op00Message := by
  decide +kernel
theorem op00_clear :
    faultOnCoefficients fault stage10_point 1 1 = false := by
  simp only [faultOnCoefficients, fault, op00_wire,
    hashFault, op00_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op01_wire :
    encodeCurvePair (2 • stage10_point) (1 • stage10_point) =
      op01Message := by
  decide +kernel
theorem op01_clear :
    faultOnCoefficients fault stage10_point 2 1 = false := by
  simp only [faultOnCoefficients, fault, op01_wire,
    hashFault, op01_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op02_wire :
    encodeCurvePair (3 • stage10_point) (3 • stage10_point) =
      op02Message := by
  decide +kernel
theorem op02_clear :
    faultOnCoefficients fault stage10_point 3 3 = false := by
  simp only [faultOnCoefficients, fault, op02_wire,
    hashFault, op02_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op03_wire :
    encodeCurvePair (6 • stage10_point) (6 • stage10_point) =
      op03Message := by
  decide +kernel
theorem op03_clear :
    faultOnCoefficients fault stage10_point 6 6 = false := by
  simp only [faultOnCoefficients, fault, op03_wire,
    hashFault, op03_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage10
