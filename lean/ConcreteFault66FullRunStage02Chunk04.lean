import ConcreteFault66Inference
import ConcreteFault66FullHashStage02

namespace Cryptopals.ConcreteFault66FullRunStage02
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.ConcreteFault66FullHashStage02
open Cryptopals.FaultOracle

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op16_wire :
    encodeCurvePair (1693 • stage02_point) (1693 • stage02_point) =
      op16Message := by
  decide +kernel
theorem op16_clear :
    faultOnCoefficients fault stage02_point 1693 1693 = false := by
  simp only [faultOnCoefficients, fault, op16_wire,
    hashFault, op16_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op17_wire :
    encodeCurvePair (3386 • stage02_point) (3386 • stage02_point) =
      op17Message := by
  decide +kernel
theorem op17_clear :
    faultOnCoefficients fault stage02_point 3386 3386 = false := by
  simp only [faultOnCoefficients, fault, op17_wire,
    hashFault, op17_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op18_wire :
    encodeCurvePair (6772 • stage02_point) (6772 • stage02_point) =
      op18Message := by
  decide +kernel
theorem op18_clear :
    faultOnCoefficients fault stage02_point 6772 6772 = false := by
  simp only [faultOnCoefficients, fault, op18_wire,
    hashFault, op18_sha256]
  decide

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem op19_wire :
    encodeCurvePair (13544 • stage02_point) (1 • stage02_point) =
      op19Message := by
  decide +kernel
theorem op19_clear :
    faultOnCoefficients fault stage02_point 13544 1 = false := by
  simp only [faultOnCoefficients, fault, op19_wire,
    hashFault, op19_sha256]
  decide

end Cryptopals.ConcreteFault66FullRunStage02
