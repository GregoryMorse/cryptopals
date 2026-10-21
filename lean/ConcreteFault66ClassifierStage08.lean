import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage08

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage08
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage08_classified :
    classify fault stage08_point [true, false, true, false, false, true, true, true] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true] = 423 := by decide
  have hstate : afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true] =
      stage08_accumulator := by
    calc
      afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true] • stage08_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage08_point 1 [true, false, true, false, false, true, true, true]
      _ = 423 • stage08_point := by rw [hcoeff]
      _ = stage08_accumulator := stage08_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage08.bits = [true, false, true, false, false, true, true, true] ++ [false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage08_point stage08_point [true, false, true, false, false, true, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage08.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage08_point [true, false, true, false, false, true, true, true] [false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage08_accumulator stage08_accumulator = false ∧
      fault stage08_doubled stage08_point = false ∧
      fault stage08_doubled stage08_doubled = false ∧
      fault stage08_added stage08_added = true := by
    simpa only [fault] using stage08_probe_faults
  exact classify_one_from_point_receipt fault
    stage08_point stage08_accumulator stage08_doubled stage08_added
    [true, false, true, false, false, true, true, true] hprefix hstate stage08_double stage08_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage08
