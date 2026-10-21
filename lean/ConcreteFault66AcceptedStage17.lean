import ConcreteFault66CanonicalLiftStage17
import ConcreteFault66ClassifierStage17
import ConcreteFault66FullRunStage17
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage17. -/
namespace Cryptopals.ConcreteFault66AcceptedStage17
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 17))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 17) = some (officialActual 17) := by
  have hx : officialWitness 17 = 4199 := by decide
  have hk : officialKnown 17 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage17.bits := by decide
  have ha : officialActual 17 = true := by decide
  have hp : canonicalPointFromX (officialWitness 17) =
      some stage17_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage17.lift
  have ht : classify fault stage17_point (officialKnown 17) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage17.stage17_classified
  have hc : oracle fault stage17_point stage17_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage17.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 17))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 17) stage17_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage17
