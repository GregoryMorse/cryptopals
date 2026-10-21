import ConcreteFault66CanonicalLiftStage12
import ConcreteFault66ClassifierStage12
import ConcreteFault66FullRunStage12
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage12. -/
namespace Cryptopals.ConcreteFault66AcceptedStage12
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 12))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 12) = some (officialActual 12) := by
  have hx : officialWitness 12 = 1739 := by decide
  have hk : officialKnown 12 = [true, false, true, false, false, true, true, true, false, true, false, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage12.bits := by decide
  have ha : officialActual 12 = true := by decide
  have hp : canonicalPointFromX (officialWitness 12) =
      some stage12_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage12.lift
  have ht : classify fault stage12_point (officialKnown 12) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage12.stage12_classified
  have hc : oracle fault stage12_point stage12_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage12.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 12))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 12) stage12_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage12
