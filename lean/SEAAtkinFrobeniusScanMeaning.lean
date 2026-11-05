import SEAAtkinFrobeniusScanWork
import SEAAtkinFrobeniusStepMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The actual integer shift/parity loop erases to the proved low-first
source scan. This relates the operational schedule to the same array
semantics used for factor-degree and Frobenius-orbit correctness. -/
namespace Cryptopals.SEAAtkinFrobeniusScanMeaning

open SchoofModularProductWork SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork SEAAtkinFrobeniusScanWork
open SEAAtkinMutableCache SEAAtkinSourceCache

theorem bits_split (iterations : Nat) (nonzero : iterations≠0) :
    iterations.bits=decide (iterations%2=1)::(iterations/2).bits := by
  by_cases odd : iterations%2=1
  · have equation : iterations=2*(iterations/2)+1 := by omega
    calc
      iterations.bits=(2*(iterations/2)+1).bits := congrArg Nat.bits equation
      _ = true::(iterations/2).bits := Nat.bit1_bits _
      _ = _ := by simp only [odd,decide_true]
  · have equation : iterations=2*(iterations/2) := by omega
    calc
      iterations.bits=(2*(iterations/2)).bits := congrArg Nat.bits equation
      _ = false::(iterations/2).bits := Nat.bit0_bits _ (by omega)
      _ = _ := by simp only [odd,decide_false]

theorem erases (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) (correct : Reciprocal p input.initial state.cache) :
    ((scan host p input bit iterations accumulator state).state.powers,
      (scan host p input bit iterations accumulator state).value)=
        hostScanBits p input.initial bit iterations.bits state.powers accumulator := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations; simp only [zero_exact,Nat.zero_bits,hostScanBits]
      · let current := step host p input bit (decide (iterations%2=1)) accumulator state
        have currentCorrect : Reciprocal p input.initial current.state.cache :=
          SEAAtkinFrobeniusStepBounds.reciprocal host p input bit _ accumulator state correct
        have currentPair : (current.state.powers,current.value)=
            cacheStep p input.initial bit state.powers (decide (iterations%2=1)) accumulator :=
          SEAAtkinFrobeniusStepMeaning.erases host p input bit _ accumulator state correct
        have later := ih (iterations/2) (by omega) (bit+1) current.value current.state currentCorrect
        rw [scan,ite_eq_right zero]
        change ((scan host p input (bit+1) (iterations/2) current.value current.state).state.powers,
          (scan host p input (bit+1) (iterations/2) current.value current.state).value)=_
        rw [later,bits_split iterations zero,hostScanBits,←currentPair]

theorem from_prefix (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations count : Nat) (accumulator : List Int) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) (powers : state.powers=towerPrefix p input.initial count)
    (ready : bit≤count) (nonempty : 0<count) :
    ((scan host p input bit iterations accumulator state).state.powers,
      (scan host p input bit iterations accumulator state).value)=
        (towerPrefix p input.initial (max count (bit+iterations.size)),
          sourceScanBits p input.initial bit iterations.bits accumulator) := by
  rw [erases host p input bit iterations accumulator state correct,powers]
  simpa only [Nat.size_eq_bits_len] using
    host_scan_from_prefix p input.initial bit count iterations.bits accumulator ready nonempty

theorem call_from_prefix (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (iterations count : Nat) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) (powers : state.powers=towerPrefix p input.initial count)
    (nonempty : 0<count) :
    ((scan host p input 0 iterations x state).state.powers,
      (scan host p input 0 iterations x state).value)=
        (towerPrefix p input.initial (max count iterations.size),sourcePower p input.initial iterations) := by
  simpa only [Nat.zero_add,sourcePower,x] using
    from_prefix host p input 0 iterations count x state correct powers (Nat.zero_le _) nonempty

end Cryptopals.SEAAtkinFrobeniusScanMeaning
