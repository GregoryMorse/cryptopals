import ConcreteFault66CanonicalLiftStage04
import ConcreteFault66ClassifierStage04
import ConcreteFault66FullRunStage04
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage04. -/
namespace Cryptopals.ConcreteFault66AcceptedStage04
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 4))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 4) = some (officialActual 4) := by
  have hx : officialWitness 4 = 514 := by decide
  have hk : officialKnown 4 = [true, false, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage04.bits := by decide
  have ha : officialActual 4 = false := by decide
  have hp : canonicalPointFromX (officialWitness 4) =
      some stage04_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage04.lift
  have ht : classify fault stage04_point (officialKnown 4) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage04.stage04_classified
  have hc : oracle fault stage04_point stage04_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage04.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 4))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 4) stage04_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage04
