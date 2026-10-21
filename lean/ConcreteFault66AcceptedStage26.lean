import ConcreteFault66CanonicalLiftStage26
import ConcreteFault66ClassifierStage26
import ConcreteFault66FullRunStage26
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage26. -/
namespace Cryptopals.ConcreteFault66AcceptedStage26
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 26))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 26) = some (officialActual 26) := by
  have hx : officialWitness 26 = 6144 := by decide
  have hk : officialKnown 26 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage26.bits := by decide
  have ha : officialActual 26 = true := by decide
  have hp : canonicalPointFromX (officialWitness 26) =
      some stage26_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage26.lift
  have ht : classify fault stage26_point (officialKnown 26) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage26.stage26_classified
  have hc : oracle fault stage26_point stage26_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage26.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 26))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 26) stage26_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage26
