import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage09

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage09
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage09_classified :
    classify fault stage09_point [true, false, true, false, false, true, true, true, false] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false] = 846 := by decide
  have hstate : afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false] =
      stage09_accumulator := by
    calc
      afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false] • stage09_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage09_point 1 [true, false, true, false, false, true, true, true, false]
      _ = 846 • stage09_point := by rw [hcoeff]
      _ = stage09_accumulator := stage09_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage09.bits = [true, false, true, false, false, true, true, true, false] ++ [true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] := by decide
  have hprefix : oracle fault stage09_point stage09_point [true, false, true, false, false, true, true, true, false] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage09.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage09_point [true, false, true, false, false, true, true, true, false] [true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true, false, true] hfull
  have hpattern : fault stage09_accumulator stage09_accumulator = false ∧
      fault stage09_doubled stage09_point = false ∧
      fault stage09_doubled stage09_doubled = true ∧
      fault stage09_added stage09_added = false := by
    simpa only [fault] using stage09_probe_faults
  exact classify_zero_from_point_receipt fault
    stage09_point stage09_accumulator stage09_doubled stage09_added
    [true, false, true, false, false, true, true, true, false] hprefix hstate stage09_double stage09_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage09
