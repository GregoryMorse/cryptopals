import ConcreteFault66CurveProbe
import Fault66BoundedScan

/-! Compose each checked curve/hash probe with the generic bit-exclusion
argument. The complete later no-fault observation remains explicit. -/
namespace Cryptopals.ConcreteFault66Inference
open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.ConcreteFault66HashProbe
open Cryptopals.FaultOracle
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
def fault (left right : Point) : Bool :=
  hashFault (encodeCurvePair left right)

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage00_target_fault :
    fault (advance stage00_point
      (afterPrefix stage00_point stage00_point []) false)
      (advance stage00_point
        (afterPrefix stage00_point stage00_point []) false) = true := by
  have hcoeff : coefficient 1 [] = 1 := by decide
  have hstate : afterPrefix stage00_point stage00_point [] =
      stage00_accumulator := by
    calc
      afterPrefix stage00_point stage00_point [] =
          coefficient 1 [] • stage00_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage00_point 1 []
      _ = 1 • stage00_point := by rw [hcoeff]
      _ = stage00_accumulator := stage00_scalar
  change hashFault (encodeCurvePair
    (advance stage00_point (afterPrefix stage00_point stage00_point []) false)
    (advance stage00_point (afterPrefix stage00_point stage00_point []) false)) = true
  rw [hstate]
  simpa [advance, stage00_double, stage00_add] using stage00_probe_faults.2.2.1

theorem stage00_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage00_point stage00_point
      ([] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage00_point []
    actual false next later stage00_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage01_target_fault :
    fault (advance stage01_point
      (afterPrefix stage01_point stage01_point [true]) true)
      (advance stage01_point
        (afterPrefix stage01_point stage01_point [true]) true) = true := by
  have hcoeff : coefficient 1 [true] = 3 := by decide
  have hstate : afterPrefix stage01_point stage01_point [true] =
      stage01_accumulator := by
    calc
      afterPrefix stage01_point stage01_point [true] =
          coefficient 1 [true] • stage01_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage01_point 1 [true]
      _ = 3 • stage01_point := by rw [hcoeff]
      _ = stage01_accumulator := stage01_scalar
  change hashFault (encodeCurvePair
    (advance stage01_point (afterPrefix stage01_point stage01_point [true]) true)
    (advance stage01_point (afterPrefix stage01_point stage01_point [true]) true)) = true
  rw [hstate]
  simpa [advance, stage01_double, stage01_add] using stage01_probe_faults.2.2.2

theorem stage01_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage01_point stage01_point
      ([true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage01_point [true]
    actual true next later stage01_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage02_target_fault :
    fault (advance stage02_point
      (afterPrefix stage02_point stage02_point [true, false]) false)
      (advance stage02_point
        (afterPrefix stage02_point stage02_point [true, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false] = 6 := by decide
  have hstate : afterPrefix stage02_point stage02_point [true, false] =
      stage02_accumulator := by
    calc
      afterPrefix stage02_point stage02_point [true, false] =
          coefficient 1 [true, false] • stage02_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage02_point 1 [true, false]
      _ = 6 • stage02_point := by rw [hcoeff]
      _ = stage02_accumulator := stage02_scalar
  change hashFault (encodeCurvePair
    (advance stage02_point (afterPrefix stage02_point stage02_point [true, false]) false)
    (advance stage02_point (afterPrefix stage02_point stage02_point [true, false]) false)) = true
  rw [hstate]
  simpa [advance, stage02_double, stage02_add] using stage02_probe_faults.2.2.1

theorem stage02_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage02_point stage02_point
      ([true, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage02_point [true, false]
    actual false next later stage02_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage03_target_fault :
    fault (advance stage03_point
      (afterPrefix stage03_point stage03_point [true, false, true]) true)
      (advance stage03_point
        (afterPrefix stage03_point stage03_point [true, false, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true] = 13 := by decide
  have hstate : afterPrefix stage03_point stage03_point [true, false, true] =
      stage03_accumulator := by
    calc
      afterPrefix stage03_point stage03_point [true, false, true] =
          coefficient 1 [true, false, true] • stage03_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage03_point 1 [true, false, true]
      _ = 13 • stage03_point := by rw [hcoeff]
      _ = stage03_accumulator := stage03_scalar
  change hashFault (encodeCurvePair
    (advance stage03_point (afterPrefix stage03_point stage03_point [true, false, true]) true)
    (advance stage03_point (afterPrefix stage03_point stage03_point [true, false, true]) true)) = true
  rw [hstate]
  simpa [advance, stage03_double, stage03_add] using stage03_probe_faults.2.2.2

theorem stage03_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage03_point stage03_point
      ([true, false, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage03_point [true, false, true]
    actual true next later stage03_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage04_target_fault :
    fault (advance stage04_point
      (afterPrefix stage04_point stage04_point [true, false, true, false]) true)
      (advance stage04_point
        (afterPrefix stage04_point stage04_point [true, false, true, false]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false] = 26 := by decide
  have hstate : afterPrefix stage04_point stage04_point [true, false, true, false] =
      stage04_accumulator := by
    calc
      afterPrefix stage04_point stage04_point [true, false, true, false] =
          coefficient 1 [true, false, true, false] • stage04_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage04_point 1 [true, false, true, false]
      _ = 26 • stage04_point := by rw [hcoeff]
      _ = stage04_accumulator := stage04_scalar
  change hashFault (encodeCurvePair
    (advance stage04_point (afterPrefix stage04_point stage04_point [true, false, true, false]) true)
    (advance stage04_point (afterPrefix stage04_point stage04_point [true, false, true, false]) true)) = true
  rw [hstate]
  simpa [advance, stage04_double, stage04_add] using stage04_probe_faults.2.2.2

theorem stage04_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage04_point stage04_point
      ([true, false, true, false] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage04_point [true, false, true, false]
    actual true next later stage04_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage05_target_fault :
    fault (advance stage05_point
      (afterPrefix stage05_point stage05_point [true, false, true, false, false]) false)
      (advance stage05_point
        (afterPrefix stage05_point stage05_point [true, false, true, false, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false] = 52 := by decide
  have hstate : afterPrefix stage05_point stage05_point [true, false, true, false, false] =
      stage05_accumulator := by
    calc
      afterPrefix stage05_point stage05_point [true, false, true, false, false] =
          coefficient 1 [true, false, true, false, false] • stage05_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage05_point 1 [true, false, true, false, false]
      _ = 52 • stage05_point := by rw [hcoeff]
      _ = stage05_accumulator := stage05_scalar
  change hashFault (encodeCurvePair
    (advance stage05_point (afterPrefix stage05_point stage05_point [true, false, true, false, false]) false)
    (advance stage05_point (afterPrefix stage05_point stage05_point [true, false, true, false, false]) false)) = true
  rw [hstate]
  simpa [advance, stage05_double, stage05_add] using stage05_probe_faults.2.2.1

theorem stage05_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage05_point stage05_point
      ([true, false, true, false, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage05_point [true, false, true, false, false]
    actual false next later stage05_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage06_target_fault :
    fault (advance stage06_point
      (afterPrefix stage06_point stage06_point [true, false, true, false, false, true]) false)
      (advance stage06_point
        (afterPrefix stage06_point stage06_point [true, false, true, false, false, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true] = 105 := by decide
  have hstate : afterPrefix stage06_point stage06_point [true, false, true, false, false, true] =
      stage06_accumulator := by
    calc
      afterPrefix stage06_point stage06_point [true, false, true, false, false, true] =
          coefficient 1 [true, false, true, false, false, true] • stage06_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage06_point 1 [true, false, true, false, false, true]
      _ = 105 • stage06_point := by rw [hcoeff]
      _ = stage06_accumulator := stage06_scalar
  change hashFault (encodeCurvePair
    (advance stage06_point (afterPrefix stage06_point stage06_point [true, false, true, false, false, true]) false)
    (advance stage06_point (afterPrefix stage06_point stage06_point [true, false, true, false, false, true]) false)) = true
  rw [hstate]
  simpa [advance, stage06_double, stage06_add] using stage06_probe_faults.2.2.1

theorem stage06_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage06_point stage06_point
      ([true, false, true, false, false, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage06_point [true, false, true, false, false, true]
    actual false next later stage06_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage07_target_fault :
    fault (advance stage07_point
      (afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true]) false)
      (advance stage07_point
        (afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true] = 211 := by decide
  have hstate : afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true] =
      stage07_accumulator := by
    calc
      afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true] • stage07_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage07_point 1 [true, false, true, false, false, true, true]
      _ = 211 • stage07_point := by rw [hcoeff]
      _ = stage07_accumulator := stage07_scalar
  change hashFault (encodeCurvePair
    (advance stage07_point (afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true]) false)
    (advance stage07_point (afterPrefix stage07_point stage07_point [true, false, true, false, false, true, true]) false)) = true
  rw [hstate]
  simpa [advance, stage07_double, stage07_add] using stage07_probe_faults.2.2.1

theorem stage07_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage07_point stage07_point
      ([true, false, true, false, false, true, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage07_point [true, false, true, false, false, true, true]
    actual false next later stage07_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage08_target_fault :
    fault (advance stage08_point
      (afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true]) true)
      (advance stage08_point
        (afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true] = 423 := by decide
  have hstate : afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true] =
      stage08_accumulator := by
    calc
      afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true] • stage08_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage08_point 1 [true, false, true, false, false, true, true, true]
      _ = 423 • stage08_point := by rw [hcoeff]
      _ = stage08_accumulator := stage08_scalar
  change hashFault (encodeCurvePair
    (advance stage08_point (afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true]) true)
    (advance stage08_point (afterPrefix stage08_point stage08_point [true, false, true, false, false, true, true, true]) true)) = true
  rw [hstate]
  simpa [advance, stage08_double, stage08_add] using stage08_probe_faults.2.2.2

theorem stage08_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage08_point stage08_point
      ([true, false, true, false, false, true, true, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage08_point [true, false, true, false, false, true, true, true]
    actual true next later stage08_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage09_target_fault :
    fault (advance stage09_point
      (afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false]) false)
      (advance stage09_point
        (afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false] = 846 := by decide
  have hstate : afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false] =
      stage09_accumulator := by
    calc
      afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false] • stage09_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage09_point 1 [true, false, true, false, false, true, true, true, false]
      _ = 846 • stage09_point := by rw [hcoeff]
      _ = stage09_accumulator := stage09_scalar
  change hashFault (encodeCurvePair
    (advance stage09_point (afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false]) false)
    (advance stage09_point (afterPrefix stage09_point stage09_point [true, false, true, false, false, true, true, true, false]) false)) = true
  rw [hstate]
  simpa [advance, stage09_double, stage09_add] using stage09_probe_faults.2.2.1

theorem stage09_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage09_point stage09_point
      ([true, false, true, false, false, true, true, true, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage09_point [true, false, true, false, false, true, true, true, false]
    actual false next later stage09_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage10_target_fault :
    fault (advance stage10_point
      (afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true]) true)
      (advance stage10_point
        (afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true] = 1693 := by decide
  have hstate : afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true] =
      stage10_accumulator := by
    calc
      afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true] • stage10_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage10_point 1 [true, false, true, false, false, true, true, true, false, true]
      _ = 1693 • stage10_point := by rw [hcoeff]
      _ = stage10_accumulator := stage10_scalar
  change hashFault (encodeCurvePair
    (advance stage10_point (afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true]) true)
    (advance stage10_point (afterPrefix stage10_point stage10_point [true, false, true, false, false, true, true, true, false, true]) true)) = true
  rw [hstate]
  simpa [advance, stage10_double, stage10_add] using stage10_probe_faults.2.2.2

theorem stage10_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage10_point stage10_point
      ([true, false, true, false, false, true, true, true, false, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage10_point [true, false, true, false, false, true, true, true, false, true]
    actual true next later stage10_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage11_target_fault :
    fault (advance stage11_point
      (afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false]) true)
      (advance stage11_point
        (afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false] = 3386 := by decide
  have hstate : afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false] =
      stage11_accumulator := by
    calc
      afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false] • stage11_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage11_point 1 [true, false, true, false, false, true, true, true, false, true, false]
      _ = 3386 • stage11_point := by rw [hcoeff]
      _ = stage11_accumulator := stage11_scalar
  change hashFault (encodeCurvePair
    (advance stage11_point (afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false]) true)
    (advance stage11_point (afterPrefix stage11_point stage11_point [true, false, true, false, false, true, true, true, false, true, false]) true)) = true
  rw [hstate]
  simpa [advance, stage11_double, stage11_add] using stage11_probe_faults.2.2.2

theorem stage11_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage11_point stage11_point
      ([true, false, true, false, false, true, true, true, false, true, false] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage11_point [true, false, true, false, false, true, true, true, false, true, false]
    actual true next later stage11_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage12_target_fault :
    fault (advance stage12_point
      (afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false]) false)
      (advance stage12_point
        (afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false] = 6772 := by decide
  have hstate : afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] =
      stage12_accumulator := by
    calc
      afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false] • stage12_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage12_point 1 [true, false, true, false, false, true, true, true, false, true, false, false]
      _ = 6772 • stage12_point := by rw [hcoeff]
      _ = stage12_accumulator := stage12_scalar
  change hashFault (encodeCurvePair
    (advance stage12_point (afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false]) false)
    (advance stage12_point (afterPrefix stage12_point stage12_point [true, false, true, false, false, true, true, true, false, true, false, false]) false)) = true
  rw [hstate]
  simpa [advance, stage12_double, stage12_add] using stage12_probe_faults.2.2.1

theorem stage12_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage12_point stage12_point
      ([true, false, true, false, false, true, true, true, false, true, false, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage12_point [true, false, true, false, false, true, true, true, false, true, false, false]
    actual false next later stage12_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage13_target_fault :
    fault (advance stage13_point
      (afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true]) true)
      (advance stage13_point
        (afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true] = 13545 := by decide
  have hstate : afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] =
      stage13_accumulator := by
    calc
      afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true] • stage13_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage13_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true]
      _ = 13545 • stage13_point := by rw [hcoeff]
      _ = stage13_accumulator := stage13_scalar
  change hashFault (encodeCurvePair
    (advance stage13_point (afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true]) true)
    (advance stage13_point (afterPrefix stage13_point stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true]) true)) = true
  rw [hstate]
  simpa [advance, stage13_double, stage13_add] using stage13_probe_faults.2.2.2

theorem stage13_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage13_point stage13_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage13_point [true, false, true, false, false, true, true, true, false, true, false, false, true]
    actual true next later stage13_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage14_target_fault :
    fault (advance stage14_point
      (afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false]) false)
      (advance stage14_point
        (afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false] = 27090 := by decide
  have hstate : afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] =
      stage14_accumulator := by
    calc
      afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false] • stage14_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage14_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false]
      _ = 27090 • stage14_point := by rw [hcoeff]
      _ = stage14_accumulator := stage14_scalar
  change hashFault (encodeCurvePair
    (advance stage14_point (afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false]) false)
    (advance stage14_point (afterPrefix stage14_point stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false]) false)) = true
  rw [hstate]
  simpa [advance, stage14_double, stage14_add] using stage14_probe_faults.2.2.1

theorem stage14_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage14_point stage14_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage14_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false]
    actual false next later stage14_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage15_target_fault :
    fault (advance stage15_point
      (afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]) false)
      (advance stage15_point
        (afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] = 54181 := by decide
  have hstate : afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] =
      stage15_accumulator := by
    calc
      afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] • stage15_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage15_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]
      _ = 54181 • stage15_point := by rw [hcoeff]
      _ = stage15_accumulator := stage15_scalar
  change hashFault (encodeCurvePair
    (advance stage15_point (afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]) false)
    (advance stage15_point (afterPrefix stage15_point stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]) false)) = true
  rw [hstate]
  simpa [advance, stage15_double, stage15_add] using stage15_probe_faults.2.2.1

theorem stage15_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage15_point stage15_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage15_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true]
    actual false next later stage15_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage16_target_fault :
    fault (advance stage16_point
      (afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]) true)
      (advance stage16_point
        (afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] = 108363 := by decide
  have hstate : afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] =
      stage16_accumulator := by
    calc
      afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] • stage16_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage16_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]
      _ = 108363 • stage16_point := by rw [hcoeff]
      _ = stage16_accumulator := stage16_scalar
  change hashFault (encodeCurvePair
    (advance stage16_point (afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]) true)
    (advance stage16_point (afterPrefix stage16_point stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]) true)) = true
  rw [hstate]
  simpa [advance, stage16_double, stage16_add] using stage16_probe_faults.2.2.2

theorem stage16_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage16_point stage16_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage16_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true]
    actual true next later stage16_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage17_target_fault :
    fault (advance stage17_point
      (afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]) false)
      (advance stage17_point
        (afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] = 216726 := by decide
  have hstate : afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] =
      stage17_accumulator := by
    calc
      afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] • stage17_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage17_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]
      _ = 216726 • stage17_point := by rw [hcoeff]
      _ = stage17_accumulator := stage17_scalar
  change hashFault (encodeCurvePair
    (advance stage17_point (afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]) false)
    (advance stage17_point (afterPrefix stage17_point stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]) false)) = true
  rw [hstate]
  simpa [advance, stage17_double, stage17_add] using stage17_probe_faults.2.2.1

theorem stage17_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage17_point stage17_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage17_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false]
    actual false next later stage17_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage18_target_fault :
    fault (advance stage18_point
      (afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]) false)
      (advance stage18_point
        (afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] = 433453 := by decide
  have hstate : afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] =
      stage18_accumulator := by
    calc
      afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] • stage18_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage18_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]
      _ = 433453 • stage18_point := by rw [hcoeff]
      _ = stage18_accumulator := stage18_scalar
  change hashFault (encodeCurvePair
    (advance stage18_point (afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]) false)
    (advance stage18_point (afterPrefix stage18_point stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]) false)) = true
  rw [hstate]
  simpa [advance, stage18_double, stage18_add] using stage18_probe_faults.2.2.1

theorem stage18_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage18_point stage18_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage18_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true]
    actual false next later stage18_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage19_target_fault :
    fault (advance stage19_point
      (afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]) true)
      (advance stage19_point
        (afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] = 866907 := by decide
  have hstate : afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] =
      stage19_accumulator := by
    calc
      afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] • stage19_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage19_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]
      _ = 866907 • stage19_point := by rw [hcoeff]
      _ = stage19_accumulator := stage19_scalar
  change hashFault (encodeCurvePair
    (advance stage19_point (afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]) true)
    (advance stage19_point (afterPrefix stage19_point stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]) true)) = true
  rw [hstate]
  simpa [advance, stage19_double, stage19_add] using stage19_probe_faults.2.2.2

theorem stage19_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage19_point stage19_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage19_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true]
    actual true next later stage19_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage20_target_fault :
    fault (advance stage20_point
      (afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]) false)
      (advance stage20_point
        (afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] = 1733814 := by decide
  have hstate : afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] =
      stage20_accumulator := by
    calc
      afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] • stage20_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage20_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]
      _ = 1733814 • stage20_point := by rw [hcoeff]
      _ = stage20_accumulator := stage20_scalar
  change hashFault (encodeCurvePair
    (advance stage20_point (afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]) false)
    (advance stage20_point (afterPrefix stage20_point stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]) false)) = true
  rw [hstate]
  simpa [advance, stage20_double, stage20_add] using stage20_probe_faults.2.2.1

theorem stage20_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage20_point stage20_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage20_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false]
    actual false next later stage20_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage21_target_fault :
    fault (advance stage21_point
      (afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]) false)
      (advance stage21_point
        (afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] = 3467629 := by decide
  have hstate : afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] =
      stage21_accumulator := by
    calc
      afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] • stage21_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage21_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]
      _ = 3467629 • stage21_point := by rw [hcoeff]
      _ = stage21_accumulator := stage21_scalar
  change hashFault (encodeCurvePair
    (advance stage21_point (afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]) false)
    (advance stage21_point (afterPrefix stage21_point stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]) false)) = true
  rw [hstate]
  simpa [advance, stage21_double, stage21_add] using stage21_probe_faults.2.2.1

theorem stage21_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage21_point stage21_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage21_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true]
    actual false next later stage21_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage22_target_fault :
    fault (advance stage22_point
      (afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]) false)
      (advance stage22_point
        (afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] = 6935259 := by decide
  have hstate : afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] =
      stage22_accumulator := by
    calc
      afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] • stage22_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage22_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]
      _ = 6935259 • stage22_point := by rw [hcoeff]
      _ = stage22_accumulator := stage22_scalar
  change hashFault (encodeCurvePair
    (advance stage22_point (afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]) false)
    (advance stage22_point (afterPrefix stage22_point stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]) false)) = true
  rw [hstate]
  simpa [advance, stage22_double, stage22_add] using stage22_probe_faults.2.2.1

theorem stage22_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage22_point stage22_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage22_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true]
    actual false next later stage22_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage23_target_fault :
    fault (advance stage23_point
      (afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]) false)
      (advance stage23_point
        (afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] = 13870519 := by decide
  have hstate : afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] =
      stage23_accumulator := by
    calc
      afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] • stage23_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage23_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]
      _ = 13870519 • stage23_point := by rw [hcoeff]
      _ = stage23_accumulator := stage23_scalar
  change hashFault (encodeCurvePair
    (advance stage23_point (afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]) false)
    (advance stage23_point (afterPrefix stage23_point stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]) false)) = true
  rw [hstate]
  simpa [advance, stage23_double, stage23_add] using stage23_probe_faults.2.2.1

theorem stage23_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage23_point stage23_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage23_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true]
    actual false next later stage23_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage24_target_fault :
    fault (advance stage24_point
      (afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]) true)
      (advance stage24_point
        (afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] = 27741039 := by decide
  have hstate : afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] =
      stage24_accumulator := by
    calc
      afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] • stage24_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage24_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]
      _ = 27741039 • stage24_point := by rw [hcoeff]
      _ = stage24_accumulator := stage24_scalar
  change hashFault (encodeCurvePair
    (advance stage24_point (afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]) true)
    (advance stage24_point (afterPrefix stage24_point stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]) true)) = true
  rw [hstate]
  simpa [advance, stage24_double, stage24_add] using stage24_probe_faults.2.2.2

theorem stage24_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage24_point stage24_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage24_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true]
    actual true next later stage24_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage25_target_fault :
    fault (advance stage25_point
      (afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]) true)
      (advance stage25_point
        (afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] = 55482078 := by decide
  have hstate : afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] =
      stage25_accumulator := by
    calc
      afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] • stage25_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage25_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]
      _ = 55482078 • stage25_point := by rw [hcoeff]
      _ = stage25_accumulator := stage25_scalar
  change hashFault (encodeCurvePair
    (advance stage25_point (afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]) true)
    (advance stage25_point (afterPrefix stage25_point stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]) true)) = true
  rw [hstate]
  simpa [advance, stage25_double, stage25_add] using stage25_probe_faults.2.2.2

theorem stage25_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage25_point stage25_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage25_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false]
    actual true next later stage25_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage26_target_fault :
    fault (advance stage26_point
      (afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]) false)
      (advance stage26_point
        (afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] = 110964156 := by decide
  have hstate : afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] =
      stage26_accumulator := by
    calc
      afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] • stage26_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage26_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]
      _ = 110964156 • stage26_point := by rw [hcoeff]
      _ = stage26_accumulator := stage26_scalar
  change hashFault (encodeCurvePair
    (advance stage26_point (afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]) false)
    (advance stage26_point (afterPrefix stage26_point stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]) false)) = true
  rw [hstate]
  simpa [advance, stage26_double, stage26_add] using stage26_probe_faults.2.2.1

theorem stage26_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage26_point stage26_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage26_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false]
    actual false next later stage26_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage27_target_fault :
    fault (advance stage27_point
      (afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]) false)
      (advance stage27_point
        (afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] = 221928313 := by decide
  have hstate : afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] =
      stage27_accumulator := by
    calc
      afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] • stage27_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage27_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]
      _ = 221928313 • stage27_point := by rw [hcoeff]
      _ = stage27_accumulator := stage27_scalar
  change hashFault (encodeCurvePair
    (advance stage27_point (afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]) false)
    (advance stage27_point (afterPrefix stage27_point stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]) false)) = true
  rw [hstate]
  simpa [advance, stage27_double, stage27_add] using stage27_probe_faults.2.2.1

theorem stage27_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage27_point stage27_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage27_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true]
    actual false next later stage27_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage28_target_fault :
    fault (advance stage28_point
      (afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]) false)
      (advance stage28_point
        (afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]) false) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] = 443856627 := by decide
  have hstate : afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] =
      stage28_accumulator := by
    calc
      afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] • stage28_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage28_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]
      _ = 443856627 • stage28_point := by rw [hcoeff]
      _ = stage28_accumulator := stage28_scalar
  change hashFault (encodeCurvePair
    (advance stage28_point (afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]) false)
    (advance stage28_point (afterPrefix stage28_point stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]) false)) = true
  rw [hstate]
  simpa [advance, stage28_double, stage28_add] using stage28_probe_faults.2.2.1

theorem stage28_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage28_point stage28_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true] ++ actual :: next :: later) = true) :
    actual = true := by
  have h := no_fault_recovers_bit_after_prefix fault stage28_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true]
    actual false next later stage28_target_fault clear
  simpa using h

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem stage29_target_fault :
    fault (advance stage29_point
      (afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]) true)
      (advance stage29_point
        (afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]) true) = true := by
  have hcoeff : coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] = 887713255 := by decide
  have hstate : afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] =
      stage29_accumulator := by
    calc
      afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] =
          coefficient 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] • stage29_point := by
        simpa only [one_nsmul] using afterPrefix_nsmul stage29_point 1 [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]
      _ = 887713255 • stage29_point := by rw [hcoeff]
      _ = stage29_accumulator := stage29_scalar
  change hashFault (encodeCurvePair
    (advance stage29_point (afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]) true)
    (advance stage29_point (afterPrefix stage29_point stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]) true)) = true
  rw [hstate]
  simpa [advance, stage29_double, stage29_add] using stage29_probe_faults.2.2.2

theorem stage29_inferred_bit (actual next : Bool) (later : List Bool)
    (clear : oracle fault stage29_point stage29_point
      ([true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true] ++ actual :: next :: later) = true) :
    actual = false := by
  have h := no_fault_recovers_bit_after_prefix fault stage29_point [true, false, true, false, false, true, true, true, false, true, false, false, true, false, true, true, false, true, true, false, true, true, true, true, false, false, true, true, true]
    actual true next later stage29_target_fault clear
  simpa using h

end Cryptopals.ConcreteFault66Inference
