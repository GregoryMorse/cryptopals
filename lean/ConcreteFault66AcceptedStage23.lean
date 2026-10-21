import ConcreteFault66CanonicalLiftStage23
import ConcreteFault66ClassifierStage23
import ConcreteFault66FullRunStage23
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage23. -/
namespace Cryptopals.ConcreteFault66AcceptedStage23
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 23))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 23) = some (officialActual 23) := by
  have hx : officialWitness 23 = 5646 := by decide
  have hk : officialKnown 23 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage23.bits := by decide
  have ha : officialActual 23 = true := by decide
  have hp : canonicalPointFromX (officialWitness 23) =
      some stage23_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage23.lift
  have ht : classify fault stage23_point (officialKnown 23) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage23.stage23_classified
  have hc : oracle fault stage23_point stage23_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage23.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 23))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 23) stage23_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage23
