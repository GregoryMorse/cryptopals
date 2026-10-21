import ConcreteFault66CanonicalLiftStage02
import ConcreteFault66ClassifierStage02
import ConcreteFault66FullRunStage02
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage02. -/
namespace Cryptopals.ConcreteFault66AcceptedStage02
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 2))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 2) = some (officialActual 2) := by
  have hx : officialWitness 2 = 214 := by decide
  have hk : officialKnown 2 = [true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage02.bits := by decide
  have ha : officialActual 2 = true := by decide
  have hp : canonicalPointFromX (officialWitness 2) =
      some stage02_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage02.lift
  have ht : classify fault stage02_point (officialKnown 2) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage02.stage02_classified
  have hc : oracle fault stage02_point stage02_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage02.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 2))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 2) stage02_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage02
