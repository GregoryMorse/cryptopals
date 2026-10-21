import ConcreteFault66CanonicalLiftStage25
import ConcreteFault66ClassifierStage25
import ConcreteFault66FullRunStage25
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage25. -/
namespace Cryptopals.ConcreteFault66AcceptedStage25
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 25))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 25) = some (officialActual 25) := by
  have hx : officialWitness 25 = 5773 := by decide
  have hk : officialKnown 25 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage25.bits := by decide
  have ha : officialActual 25 = false := by decide
  have hp : canonicalPointFromX (officialWitness 25) =
      some stage25_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage25.lift
  have ht : classify fault stage25_point (officialKnown 25) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage25.stage25_classified
  have hc : oracle fault stage25_point stage25_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage25.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 25))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 25) stage25_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage25
