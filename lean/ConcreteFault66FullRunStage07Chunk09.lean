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
theorem op36_wire :
    encodeCurvePair (13870518 • stage07_point) (1 • stage07_point) =
      op36Message := by
  decide +kernel
theorem op36_clear :
    faultOnCoefficients fault stage07_point 13870518 1 = false := by
  simp only [faultOnCoefficients, fault, op36_wire,
    hashFault, op36_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op37_wire :
    encodeCurvePair (13870519 • stage07_point) (13870519 • stage07_point) =
      op37Message := by
  decide +kernel
theorem op37_clear :
    faultOnCoefficients fault stage07_point 13870519 13870519 = false := by
  simp only [faultOnCoefficients, fault, op37_wire,
    hashFault, op37_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op38_wire :
    encodeCurvePair (27741038 • stage07_point) (1 • stage07_point) =
      op38Message := by
  decide +kernel
theorem op38_clear :
    faultOnCoefficients fault stage07_point 27741038 1 = false := by
  simp only [faultOnCoefficients, fault, op38_wire,
    hashFault, op38_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op39_wire :
    encodeCurvePair (27741039 • stage07_point) (27741039 • stage07_point) =
      op39Message := by
  decide +kernel
theorem op39_clear :
    faultOnCoefficients fault stage07_point 27741039 27741039 = false := by
  simp only [faultOnCoefficients, fault, op39_wire,
    hashFault, op39_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage07
