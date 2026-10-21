import Fault66Classifier
import ConcreteFault66Inference
import ConcreteFault66FullRunStage28

/-! Kernel-checked source classifier outcomes for accepted probes. -/
namespace Cryptopals.ConcreteFault66ClassifierStage28
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66Inference
open Cryptopals.FaultOracle

theorem stage28_classified :
    classify fault stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] = some false := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] = 443856627 := by decide
  have hstate : afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] =
      stage28_accumulator := by
    calc
      afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] • stage28_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage28_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]
      _ = 443856627 • stage28_point := by rw [hcoeff]
      _ = stage28_accumulator := stage28_scalar
  have hsplit : Cryptopals.ConcreteFault66FullRunStage28.bits = [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] ++ [true, false, true] := by decide
  have hprefix : oracle fault stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] = true := by
    have hfull := Cryptopals.ConcreteFault66FullRunStage28.oracle_clear
    rw [hsplit] at hfull
    exact oracle_prefix_clear fault stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] [true, false, true] hfull
  have hpattern : fault stage28_accumulator stage28_accumulator = false ∧
      fault stage28_doubled stage28_point = false ∧
      fault stage28_doubled stage28_doubled = true ∧
      fault stage28_added stage28_added = false := by
    simpa only [fault] using stage28_probe_faults
  exact classify_zero_from_point_receipt fault
    stage28_point stage28_accumulator stage28_doubled stage28_added
    [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] hprefix hstate stage28_double stage28_add hpattern

end Cryptopals.ConcreteFault66ClassifierStage28
