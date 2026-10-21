import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage25

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage25
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage25_classified :
    classify fault stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] = 55482078 := by decide
  have hstate : afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] =
      stage25_accumulator := by
    calc
      afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] • stage25_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage25_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]
      _ = 55482078 • stage25_point := by rw [hcoeff]
      _ = stage25_accumulator := stage25_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage25.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] ++ [false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage25.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] [false, true, true, true, false, true] hfull
  have hpattern : fault stage25_accumulator stage25_accumulator = false ∧
      fault stage25_doubled stage25_point = false ∧
      fault stage25_doubled stage25_doubled = false ∧
      fault stage25_added stage25_added = true := by
    simpa only [fault] using stage25_probe_faults
  exact classify_one_from_point_receipt fault
    stage25_point stage25_accumulator stage25_doubled stage25_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] hprefix hstate stage25_double stage25_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage25
