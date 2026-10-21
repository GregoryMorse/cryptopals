import ConcreteFault66CanonicalLiftStage05
import ConcreteFault66ClassifierStage05
import ConcreteFault66FullRunStage05
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage05. -/
namespace Cryptopals.ConcreteFault66AcceptedStage05
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 5))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 5) = some (officialActual 5) := by
  have hx : officialWitness 5 = 673 := by decide
  have hk : officialKnown 5 = [true, false, true, false, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage05.bits := by decide
  have ha : officialActual 5 = true := by decide
  have hp : canonicalPointFromX (officialWitness 5) =
      some stage05_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage05.lift
  have ht : classify fault stage05_point (officialKnown 5) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage05.stage05_classified
  have hc : oracle fault stage05_point stage05_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage05.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 5))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 5) stage05_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage05
