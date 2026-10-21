import ConcreteFault66CanonicalLiftStage27
import ConcreteFault66ClassifierStage27
import ConcreteFault66FullRunStage27
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage27. -/
namespace Cryptopals.ConcreteFault66AcceptedStage27
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 27))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 27) = some (officialActual 27) := by
  have hx : officialWitness 27 = 6611 := by decide
  have hk : officialKnown 27 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage27.bits := by decide
  have ha : officialActual 27 = true := by decide
  have hp : canonicalPointFromX (officialWitness 27) =
      some stage27_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage27.lift
  have ht : classify fault stage27_point (officialKnown 27) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage27.stage27_classified
  have hc : oracle fault stage27_point stage27_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage27.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 27))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 27) stage27_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage27
