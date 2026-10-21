import ConcreteFault66Inference
import ConcreteFault66FullHashStage19

namespace Cryptopals.ConcreteFault66FullRunStage19
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage19
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op32_wire :
    encodeCurvePair (3467628 • stage19_point) (1 • stage19_point) =
      op32Message := by
  decide +kernel
theorem op32_clear :
    faultOnCoefficients fault stage19_point 3467628 1 = false := by
  simp only [faultOnCoefficients, fault, op32_wire,
    hashFault, op32_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op33_wire :
    encodeCurvePair (3467629 • stage19_point) (3467629 • stage19_point) =
      op33Message := by
  decide +kernel
theorem op33_clear :
    faultOnCoefficients fault stage19_point 3467629 3467629 = false := by
  simp only [faultOnCoefficients, fault, op33_wire,
    hashFault, op33_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op34_wire :
    encodeCurvePair (6935258 • stage19_point) (1 • stage19_point) =
      op34Message := by
  decide +kernel
theorem op34_clear :
    faultOnCoefficients fault stage19_point 6935258 1 = false := by
  simp only [faultOnCoefficients, fault, op34_wire,
    hashFault, op34_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op35_wire :
    encodeCurvePair (6935259 • stage19_point) (6935259 • stage19_point) =
      op35Message := by
  decide +kernel
theorem op35_clear :
    faultOnCoefficients fault stage19_point 6935259 6935259 = false := by
  simp only [faultOnCoefficients, fault, op35_wire,
    hashFault, op35_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage19
