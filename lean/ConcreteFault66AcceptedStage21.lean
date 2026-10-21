import ConcreteFault66CanonicalLiftStage21
import ConcreteFault66ClassifierStage21
import ConcreteFault66FullRunStage21
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage21. -/
namespace Cryptopals.ConcreteFault66AcceptedStage21
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 21))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 21) = some (officialActual 21) := by
  have hx : officialWitness 21 = 5037 := by decide
  have hk : officialKnown 21 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage21.bits := by decide
  have ha : officialActual 21 = true := by decide
  have hp : canonicalPointFromX (officialWitness 21) =
      some stage21_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage21.lift
  have ht : classify fault stage21_point (officialKnown 21) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage21.stage21_classified
  have hc : oracle fault stage21_point stage21_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage21.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 21))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 21) stage21_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage21
