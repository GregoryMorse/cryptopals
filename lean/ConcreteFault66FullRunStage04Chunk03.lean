import ConcreteFault66Inference
import ConcreteFault66FullHashStage04

namespace Cryptopals.ConcreteFault66FullRunStage04
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage04
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op12_wire :
    encodeCurvePair (422 • stage04_point) (1 • stage04_point) =
      op12Message := by
  decide +kernel
theorem op12_clear :
    faultOnCoefficients fault stage04_point 422 1 = false := by
  simp only [faultOnCoefficients, fault, op12_wire,
    hashFault, op12_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op13_wire :
    encodeCurvePair (423 • stage04_point) (423 • stage04_point) =
      op13Message := by
  decide +kernel
theorem op13_clear :
    faultOnCoefficients fault stage04_point 423 423 = false := by
  simp only [faultOnCoefficients, fault, op13_wire,
    hashFault, op13_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op14_wire :
    encodeCurvePair (846 • stage04_point) (846 • stage04_point) =
      op14Message := by
  decide +kernel
theorem op14_clear :
    faultOnCoefficients fault stage04_point 846 846 = false := by
  simp only [faultOnCoefficients, fault, op14_wire,
    hashFault, op14_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op15_wire :
    encodeCurvePair (1692 • stage04_point) (1 • stage04_point) =
      op15Message := by
  decide +kernel
theorem op15_clear :
    faultOnCoefficients fault stage04_point 1692 1 = false := by
  simp only [faultOnCoefficients, fault, op15_wire,
    hashFault, op15_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage04
