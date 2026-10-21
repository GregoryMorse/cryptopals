import ConcreteFault66CanonicalLiftStage18
import ConcreteFault66ClassifierStage18
import ConcreteFault66FullRunStage18
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage18. -/
namespace Cryptopals.ConcreteFault66AcceptedStage18
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 18))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 18) = some (officialActual 18) := by
  have hx : officialWitness 18 = 4559 := by decide
  have hk : officialKnown 18 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage18.bits := by decide
  have ha : officialActual 18 = true := by decide
  have hp : canonicalPointFromX (officialWitness 18) =
      some stage18_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage18.lift
  have ht : classify fault stage18_point (officialKnown 18) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage18.stage18_classified
  have hc : oracle fault stage18_point stage18_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage18.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 18))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 18) stage18_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage18
