import ConcreteFault66CanonicalLiftStage19
import ConcreteFault66ClassifierStage19
import ConcreteFault66FullRunStage19
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage19. -/
namespace Cryptopals.ConcreteFault66AcceptedStage19
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 19))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 19) = some (officialActual 19) := by
  have hx : officialWitness 19 = 4714 := by decide
  have hk : officialKnown 19 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage19.bits := by decide
  have ha : officialActual 19 = false := by decide
  have hp : canonicalPointFromX (officialWitness 19) =
      some stage19_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage19.lift
  have ht : classify fault stage19_point (officialKnown 19) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage19.stage19_classified
  have hc : oracle fault stage19_point stage19_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage19.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 19))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 19) stage19_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage19
