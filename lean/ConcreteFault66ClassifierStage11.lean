import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage11

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage11
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage11_classified :
    classify fault stage11_point [true, false, true, false, false, true, true, true, false, true, false] = some true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false] = 3386 := by decide
  have hstate : afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false] =
      stage11_accumulator := by
    calc
      afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false] • stage11_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage11_point 1 [true, false, true, false, false, true, true, true, false, true, false]
      _ = 3386 • stage11_point := by rw [hcoeff]
      _ = stage11_accumulator := stage11_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage11.bits = [true, false, true, false, false, true, true, true, false, true, false] ++ [false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage11.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage11_point [true, false, true, false, false, true, true, true, false, true, false] [false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage11_accumulator stage11_accumulator = false ∧
      fault stage11_doubled stage11_point = false ∧
      fault stage11_doubled stage11_doubled = false ∧
      fault stage11_added stage11_added = true := by
    simpa only [fault] using stage11_probe_faults
  exact classify_one_from_point_receipt fault
    stage11_point stage11_accumulator stage11_doubled stage11_added
    [true, false, true, false, false, true, true, true, false, true, false] hprefix hstate stage11_double stage11_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage11
