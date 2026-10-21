import ConcreteFault66CanonicalLiftStage01
import ConcreteFault66ClassifierStage01
import ConcreteFault66FullRunStage01
import Fault66OfficialSchedule

/-! Discharge the official indexed-scan premise at stage01. -/
namespace Cryptopals.ConcreteFault66AcceptedStage01
open Cryptopals.FaultOracle
open Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem accepted :
    indexedProbe canonicalPointFromX
      (fun candidate => classify fault candidate (officialKnown 1))
      (fun candidate => oracle fault candidate candidate officialOracleBits)
      (officialWitness 1) = some (officialActual 1) := by
  have hx : officialWitness 1 = 72 := by decide
  have hk : officialKnown 1 = [true] := by decide
  have hb : officialOracleBits = Cryptopals.ConcreteFault66FullRunStage01.bits := by decide
  have ha : officialActual 1 = false := by decide
  have hp : canonicalPointFromX (officialWitness 1) =
      some stage01_point := by
    rw [hx]
    exact Cryptopals.ConcreteFault66CanonicalLiftStage01.lift
  have ht : classify fault stage01_point (officialKnown 1) =
      some true := by
    rw [hk]
    exact Cryptopals.ConcreteFault66ClassifierStage01.stage01_classified
  have hc : oracle fault stage01_point stage01_point
      officialOracleBits = true := by
    rw [hb]
    exact Cryptopals.ConcreteFault66FullRunStage01.oracle_clear
  have result := indexed_probe_of_accepted canonicalPointFromX
    (fun candidate => classify fault candidate (officialKnown 1))
    (fun candidate => oracle fault candidate candidate officialOracleBits)
    (officialWitness 1) stage01_point true hp ht hc
  rw [ha]
  simpa only [Bool.not_true] using result

end Cryptopals.ConcreteFault66AcceptedStage01
