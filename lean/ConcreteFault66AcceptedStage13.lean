import ConcreteFault66CanonicalLiftStage13
import ConcreteFault66ClassifierStage13
import ConcreteFault66FullRunStage13
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage13. -/
namespace Cryptopals.ConcreteFault66AcceptedStage13
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 13))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 13) = some (officialActual 13) := by
  have hx : officialWitness 13 = 2372 := by decide
  have hk : officialKnown 13 = [true, false, true, false, false, true, true, true, false, true, false, false, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage13.bits := by decide
  have ha : officialActual 13 = false := by decide
  have hp : canonicalPointFromX (officialWitness 13) =
      some stage13_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage13.lift
  have ht : classify fault stage13_point (officialKnown 13) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage13.stage13_classified
  have hc : oracle fault stage13_point stage13_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage13.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 13))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 13) stage13_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage13
