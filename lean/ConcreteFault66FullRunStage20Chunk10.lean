import ConcreteFault66Inference
import ConcreteFault66FullHashStage20

namespace Cryptopals.ConcreteFault66FullRunStage20
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage20
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op40_wire :
    encodeCurvePair (55482078 • stage20_point) (55482078 • stage20_point) =
      op40Message := by
  decide +kernel
theorem op40_clear :
    faultOnCoefficients fault stage20_point 55482078 55482078 = false := by
  simp only [faultOnCoefficients, fault, op40_wire,
    hashFault, op40_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op41_wire :
    encodeCurvePair (110964156 • stage20_point) (110964156 • stage20_point) =
      op41Message := by
  decide +kernel
theorem op41_clear :
    faultOnCoefficients fault stage20_point 110964156 110964156 = false := by
  simp only [faultOnCoefficients, fault, op41_wire,
    hashFault, op41_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op42_wire :
    encodeCurvePair (221928312 • stage20_point) (1 • stage20_point) =
      op42Message := by
  decide +kernel
theorem op42_clear :
    faultOnCoefficients fault stage20_point 221928312 1 = false := by
  simp only [faultOnCoefficients, fault, op42_wire,
    hashFault, op42_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op43_wire :
    encodeCurvePair (221928313 • stage20_point) (221928313 • stage20_point) =
      op43Message := by
  decide +kernel
theorem op43_clear :
    faultOnCoefficients fault stage20_point 221928313 221928313 = false := by
  simp only [faultOnCoefficients, fault, op43_wire,
    hashFault, op43_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage20
