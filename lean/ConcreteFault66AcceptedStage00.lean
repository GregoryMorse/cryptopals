import ConcreteFault66CanonicalLiftStage00
import ConcreteFault66ClassifierStage00
import ConcreteFault66FullRunStage00
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage00. -/
namespace Cryptopals.ConcreteFault66AcceptedStage00
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 0))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 0) = some (officialActual 0) := by
  have hx : officialWitness 0 = 17 := by decide
  have hk : officialKnown 0 = [] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage00.bits := by decide
  have ha : officialActual 0 = true := by decide
  have hp : canonicalPointFromX (officialWitness 0) =
      some stage00_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage00.lift
  have ht : classify fault stage00_point (officialKnown 0) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage00.stage00_classified
  have hc : oracle fault stage00_point stage00_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage00.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 0))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 0) stage00_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage00
