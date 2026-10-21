import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage05

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage05
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage05_classified :
    classify fault stage05_point [true, false, true, false, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false] = 52 := by decide
  have hstate : afterPrefix stage05_point stage05_point [true, false, true, false, false] =
      stage05_accumulator := by
    calc
      afterPrefix stage05_point stage05_point [true, false, true, false, false] =
          coefficient 1 [true, false, true, false, false] • stage05_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage05_point 1 [true, false, true, false, false]
      _ = 52 • stage05_point := by rw [hcoeff]
      _ = stage05_accumulator := stage05_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage05.bits = [true, false, true, false, false] ++ [true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage05_point stage05_point [true, false, true, false, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage05.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage05_point [true, false, true, false, false] [true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage05_accumulator stage05_accumulator = false ∧
      fault stage05_doubled stage05_point = false ∧
      fault stage05_doubled stage05_doubled = true ∧
      fault stage05_added stage05_added = false := by
    simpa only [fault] using stage05_probe_faults
  exact classify_zero_from_point_receipt fault
    stage05_point stage05_accumulator stage05_doubled stage05_added
    [true, false, true, false, false] hprefix hstate stage05_double stage05_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage05
