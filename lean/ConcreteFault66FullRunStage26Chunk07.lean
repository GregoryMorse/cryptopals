import ConcreteFault66Inference
import ConcreteFault66FullHashStage26

namespace Cryptopals.ConcreteFault66FullRunStage26
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage26
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op28_wire :
    encodeCurvePair (433453 • stage26_point) (433453 • stage26_point) =
      op28Message := by
  decide +kernel
theorem op28_clear :
    faultOnCoefficients fault stage26_point 433453 433453 = false := by
  simp only [faultOnCoefficients, fault, op28_wire,
    hashFault, op28_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op29_wire :
    encodeCurvePair (866906 • stage26_point) (1 • stage26_point) =
      op29Message := by
  decide +kernel
theorem op29_clear :
    faultOnCoefficients fault stage26_point 866906 1 = false := by
  simp only [faultOnCoefficients, fault, op29_wire,
    hashFault, op29_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op30_wire :
    encodeCurvePair (866907 • stage26_point) (866907 • stage26_point) =
      op30Message := by
  decide +kernel
theorem op30_clear :
    faultOnCoefficients fault stage26_point 866907 866907 = false := by
  simp only [faultOnCoefficients, fault, op30_wire,
    hashFault, op30_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op31_wire :
    encodeCurvePair (1733814 • stage26_point) (1733814 • stage26_point) =
      op31Message := by
  decide +kernel
theorem op31_clear :
    faultOnCoefficients fault stage26_point 1733814 1733814 = false := by
  simp only [faultOnCoefficients, fault, op31_wire,
    hashFault, op31_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage26
