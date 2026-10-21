import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage01

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage01
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage01_classified :
    classify fault stage01_point [true] = some true := by
  have hcoeff : coefficient 1 [true] = 3 := by decide
  have hstate : afterPrefix stage01_point stage01_point [true] =
      stage01_accumulator := by
    calc
      afterPrefix stage01_point stage01_point [true] =
          coefficient 1 [true] • stage01_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage01_point 1 [true]
      _ = 3 • stage01_point := by rw [hcoeff]
      _ = stage01_accumulator := stage01_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage01.bits = [true] ++ [false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage01_point stage01_point [true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage01.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage01_point [true] [false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage01_accumulator stage01_accumulator = false ∧
      fault stage01_doubled stage01_point = false ∧
      fault stage01_doubled stage01_doubled = false ∧
      fault stage01_added stage01_added = true := by
    simpa only [fault] using stage01_probe_faults
  exact classify_one_from_point_receipt fault
    stage01_point stage01_accumulator stage01_doubled stage01_added
    [true] hprefix hstate stage01_double stage01_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage01
