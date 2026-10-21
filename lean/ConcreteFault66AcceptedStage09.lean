import ConcreteFault66CanonicalLiftStage09
import ConcreteFault66ClassifierStage09
import ConcreteFault66FullRunStage09
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage09. -/
namespace Cryptopals.ConcreteFault66AcceptedStage09
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 9))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 9) = some (officialActual 9) := by
  have hx : officialWitness 9 = 1079 := by decide
  have hk : officialKnown 9 = [true, false, true, false, false, true, true, true, false] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage09.bits := by decide
  have ha : officialActual 9 = true := by decide
  have hp : canonicalPointFromX (officialWitness 9) =
      some stage09_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage09.lift
  have ht : classify fault stage09_point (officialKnown 9) =
      some false := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage09.stage09_classified
  have hc : oracle fault stage09_point stage09_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage09.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 9))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 9) stage09_point false hp ht hc
  rw [ha]
  simpa only [Bool.not_false] using result

end Cryptopals.ConcreteFault66AcceptedStage09
