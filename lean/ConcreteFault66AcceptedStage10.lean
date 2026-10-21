import ConcreteFault66CanonicalLiftStage10
import ConcreteFault66ClassifierStage10
import ConcreteFault66FullRunStage10
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage10. -/
namespace Cryptopals.ConcreteFault66AcceptedStage10
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 10))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 10) = some (officialActual 10) := by
  have hx : officialWitness 10 = 1349 := by decide
  have hk : officialKnown 10 = [true, false, true, false, false, true, true, true, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage10.bits := by decide
  have ha : officialActual 10 = false := by decide
  have hp : canonicalPointFromX (officialWitness 10) =
      some stage10_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage10.lift
  have ht : classify fault stage10_point (officialKnown 10) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage10.stage10_classified
  have hc : oracle fault stage10_point stage10_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage10.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 10))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 10) stage10_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage10
