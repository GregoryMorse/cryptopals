import ConcreteFault66Inference
import ConcreteFault66FullHashStage06

namespace Cryptopals.ConcreteFault66FullRunStage06
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage06
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op44_wire :
    encodeCurvePair (443856626 • stage06_point) (1 • stage06_point) =
      op44Message := by
  decide +kernel
theorem op44_clear :
    faultOnCoefficients fault stage06_point 443856626 1 = false := by
  simp only [faultOnCoefficients, fault, op44_wire,
    hashFault, op44_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op45_wire :
    encodeCurvePair (443856627 • stage06_point) (443856627 • stage06_point) =
      op45Message := by
  decide +kernel
theorem op45_clear :
    faultOnCoefficients fault stage06_point 443856627 443856627 = false := by
  simp only [faultOnCoefficients, fault, op45_wire,
    hashFault, op45_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op46_wire :
    encodeCurvePair (887713254 • stage06_point) (1 • stage06_point) =
      op46Message := by
  decide +kernel
theorem op46_clear :
    faultOnCoefficients fault stage06_point 887713254 1 = false := by
  simp only [faultOnCoefficients, fault, op46_wire,
    hashFault, op46_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op47_wire :
    encodeCurvePair (887713255 • stage06_point) (887713255 • stage06_point) =
      op47Message := by
  decide +kernel
theorem op47_clear :
    faultOnCoefficients fault stage06_point 887713255 887713255 = false := by
  simp only [faultOnCoefficients, fault, op47_wire,
    hashFault, op47_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage06
