import ConcreteFault66CanonicalLiftStage24
import ConcreteFault66ClassifierStage24
import ConcreteFault66FullRunStage24
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage24. -/
namespace Cryptopals.ConcreteFault66AcceptedStage24
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 24))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 24) = some (officialActual 24) := by
  have hx : officialWitness 24 = 5761 := by decide
  have hk : officialKnown 24 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage24.bits := by decide
  have ha : officialActual 24 = false := by decide
  have hp : canonicalPointFromX (officialWitness 24) =
      some stage24_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage24.lift
  have ht : classify fault stage24_point (officialKnown 24) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage24.stage24_classified
  have hc : oracle fault stage24_point stage24_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage24.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 24))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 24) stage24_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage24
