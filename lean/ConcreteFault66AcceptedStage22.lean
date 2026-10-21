import ConcreteFault66CanonicalLiftStage22
import ConcreteFault66ClassifierStage22
import ConcreteFault66FullRunStage22
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage22. -/
namespace Cryptopals.ConcreteFault66AcceptedStage22
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 22))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 22) = some (officialActual 22) := by
  have hx : officialWitness 22 = 5541 := by decide
  have hk : officialKnown 22 = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage22.bits := by decide
  have ha : officialActual 22 = true := by decide
  have hp : canonicalPointFromX (officialWitness 22) =
      some stage22_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage22.lift
  have ht : classify fault stage22_point (officialKnown 22) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage22.stage22_classified
  have hc : oracle fault stage22_point stage22_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage22.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 22))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 22) stage22_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage22
