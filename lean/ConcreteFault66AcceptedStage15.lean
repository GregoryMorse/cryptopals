import ConcreteFault66CanonicalLiftStage15
import ConcreteFault66ClassifierStage15
import ConcreteFault66FullRunStage15
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage15. -/
namespace Cryptopals.ConcreteFault66AcceptedStage15
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 15))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 15) = some (officialActual 15) := by
  have hx : officialWitness 15 = 3216 := by decide
  have hk : officialKnown 15 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage15.bits := by decide
  have ha : officialActual 15 = true := by decide
  have hp : canonicalPointFromX (officialWitness 15) =
      some stage15_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage15.lift
  have ht : classify fault stage15_point (officialKnown 15) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage15.stage15_classified
  have hc : oracle fault stage15_point stage15_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage15.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 15))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 15) stage15_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage15
