import ConcreteFault66CanonicalLiftStage06
import ConcreteFault66ClassifierStage06
import ConcreteFault66FullRunStage06
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage06. -/
namespace Cryptopals.ConcreteFault66AcceptedStage06
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 6))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 6) = some (officialActual 6) := by
  have hx : officialWitness 6 = 699 := by decide
  have hk : officialKnown 6 = [true, false, true, false, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage06.bits := by decide
  have ha : officialActual 6 = true := by decide
  have hp : canonicalPointFromX (officialWitness 6) =
      some stage06_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage06.lift
  have ht : classify fault stage06_point (officialKnown 6) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage06.stage06_classified
  have hc : oracle fault stage06_point stage06_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage06.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 6))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 6) stage06_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage06
