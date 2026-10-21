import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage02

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage02
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage02_classified :
    classify fault stage02_point [true, false] = some false := by
  have hcoeff : coefficient 1 [true, false] = 6 := by decide
  have hstate : afterPrefix stage02_point stage02_point [true, false] =
      stage02_accumulator := by
    calc
      afterPrefix stage02_point stage02_point [true, false] =
          coefficient 1 [true, false] • stage02_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage02_point 1 [true, false]
      _ = 6 • stage02_point := by rw [hcoeff]
      _ = stage02_accumulator := stage02_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage02.bits = [true, false] ++ [true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage02_point stage02_point [true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage02.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage02_point [true, false] [true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage02_accumulator stage02_accumulator = false ∧
      fault stage02_doubled stage02_point = false ∧
      fault stage02_doubled stage02_doubled = true ∧
      fault stage02_added stage02_added = false := by
    simpa only [fault] using stage02_probe_faults
  exact classify_zero_from_point_receipt fault
    stage02_point stage02_accumulator stage02_doubled stage02_added
    [true, false] hprefix hstate stage02_double stage02_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage02
