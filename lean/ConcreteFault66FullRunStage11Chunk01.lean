import ConcreteFault66Inference
import ConcreteFault66FullHashStage11

namespace Cryptopals.ConcreteFault66FullRunStage11
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage11
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op04_wire :
    encodeCurvePair (12 • stage11_point) (1 • stage11_point) =
      op04Message := by
  decide +kernel
theorem op04_clear :
    faultOnCoefficients fault stage11_point 12 1 = false := by
  simp only [faultOnCoefficients, fault, op04_wire,
    hashFault, op04_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op05_wire :
    encodeCurvePair (13 • stage11_point) (13 • stage11_point) =
      op05Message := by
  decide +kernel
theorem op05_clear :
    faultOnCoefficients fault stage11_point 13 13 = false := by
  simp only [faultOnCoefficients, fault, op05_wire,
    hashFault, op05_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op06_wire :
    encodeCurvePair (26 • stage11_point) (26 • stage11_point) =
      op06Message := by
  decide +kernel
theorem op06_clear :
    faultOnCoefficients fault stage11_point 26 26 = false := by
  simp only [faultOnCoefficients, fault, op06_wire,
    hashFault, op06_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op07_wire :
    encodeCurvePair (52 • stage11_point) (52 • stage11_point) =
      op07Message := by
  decide +kernel
theorem op07_clear :
    faultOnCoefficients fault stage11_point 52 52 = false := by
  simp only [faultOnCoefficients, fault, op07_wire,
    hashFault, op07_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage11
