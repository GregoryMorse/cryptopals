import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage22

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage22
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage22_classified :
    classify fault stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] = 6935259 := by decide
  have hstate : afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] =
      stage22_accumulator := by
    calc
      afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] • stage22_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage22_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]
      _ = 6935259 • stage22_point := by rw [hcoeff]
      _ = stage22_accumulator := stage22_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage22.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] ++ [true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage22.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] [true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage22_accumulator stage22_accumulator = false ∧
      fault stage22_doubled stage22_point = false ∧
      fault stage22_doubled stage22_doubled = true ∧
      fault stage22_added stage22_added = false := by
    simpa only [fault] using stage22_probe_faults
  exact classify_zero_from_point_receipt fault
    stage22_point stage22_accumulator stage22_doubled stage22_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] hprefix hstate stage22_double stage22_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage22
