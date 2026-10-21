import ConcreteFault66CanonicalLiftStage07
import ConcreteFault66ClassifierStage07
import ConcreteFault66FullRunStage07
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage07. -/
namespace Cryptopals.ConcreteFault66AcceptedStage07
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 7))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 7) = some (officialActual 7) := by
  have hx : officialWitness 7 = 771 := by decide
  have hk : officialKnown 7 = [true, false, true, false, false, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage07.bits := by decide
  have ha : officialActual 7 = true := by decide
  have hp : canonicalPointFromX (officialWitness 7) =
      some stage07_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage07.lift
  have ht : classify fault stage07_point (officialKnown 7) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage07.stage07_classified
  have hc : oracle fault stage07_point stage07_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage07.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 7))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 7) stage07_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage07
