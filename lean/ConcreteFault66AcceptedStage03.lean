import ConcreteFault66CanonicalLiftStage03
import ConcreteFault66ClassifierStage03
import ConcreteFault66FullRunStage03
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage03. -/
namespace Cryptopals.ConcreteFault66AcceptedStage03
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 3))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 3) = some (officialActual 3) := by
  have hx : officialWitness 3 = 294 := by decide
  have hk : officialKnown 3 = [true, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage03.bits := by decide
  have ha : officialActual 3 = false := by decide
  have hp : canonicalPointFromX (officialWitness 3) =
      some stage03_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage03.lift
  have ht : classify fault stage03_point (officialKnown 3) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage03.stage03_classified
  have hc : oracle fault stage03_point stage03_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage03.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 3))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 3) stage03_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage03
