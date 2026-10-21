import ConcreteFault66CanonicalLiftStage14
import ConcreteFault66ClassifierStage14
import ConcreteFault66FullRunStage14
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage14. -/
namespace Cryptopals.ConcreteFault66AcceptedStage14
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 14))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 14) = some (officialActual 14) := by
  have hx : officialWitness 14 = 2987 := by decide
  have hk : officialKnown 14 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage14.bits := by decide
  have ha : officialActual 14 = true := by decide
  have hp : canonicalPointFromX (officialWitness 14) =
      some stage14_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage14.lift
  have ht : classify fault stage14_point (officialKnown 14) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage14.stage14_classified
  have hc : oracle fault stage14_point stage14_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage14.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 14))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 14) stage14_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage14
