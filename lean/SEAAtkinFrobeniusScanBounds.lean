import SEAAtkinFrobeniusScanWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete integer-scan cost. Bounds apply to every selected or zero
bit and every retained state, without a successful factor-degree result. -/
namespace Cryptopals.SEAAtkinFrobeniusScanBounds

open SchoofSignedProductWork SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork SEAAtkinFrobeniusScanWork

def roundBudget (cap : Nat) : Nat := 2*controlBudget cap+SchoofBinaryPowerWork.bitBudget cap+7

theorem closed (host : Bool) (p cap : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime)
    (ready : bit≤state.powers.length) (length : state.powers.length≤cap) (within : bit+iterations.size≤cap)
    (accBound : Bounded p.size input.initial.length accumulator) (safe : BoundedRuntime p input.initial.length state) :
    Bounded p.size input.initial.length (scan host p input bit iterations accumulator state).value ∧
      BoundedRuntime p input.initial.length (scan host p input bit iterations accumulator state).state ∧
        (scan host p input bit iterations accumulator state).cost≤
          (scan host p input bit iterations accumulator state).extensions*growthBudget host p input.initial.length cap+
            (scan host p input bit iterations accumulator state).selected*selectionBudget host p input.initial.length cap+
              iterations.size*roundBudget cap+1 := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations
        simp only [zero_exact,Nat.size_zero,Nat.zero_mul,Nat.zero_add]
        exact ⟨accBound,safe,Nat.le_refl _⟩
      · let current := step host p input bit (decide (iterations%2=1)) accumulator state
        have size := SchoofBinaryPowerWork.size_half iterations zero
        have bitBound : bit<cap := by omega
        have currentSafe := SEAAtkinFrobeniusStepBounds.closed host p input bit (decide (iterations%2=1)) accumulator state ready accBound safe
        have currentReady : bit+1≤current.state.powers.length :=
          SEAAtkinFrobeniusStepBounds.ready_after host p input bit _ accumulator state ready
        have currentLength : current.state.powers.length≤cap := by
          rw [SEAAtkinFrobeniusStepBounds.length_max host p input bit _ accumulator state ready]
          omega
        have later := ih (iterations/2) (by omega) (bit+1) current.value current.state currentReady currentLength
          (by omega) currentSafe.1 currentSafe.2
        have currentCost : current.cost≤current.extensions*growthBudget host p input.initial.length cap+
            (if iterations%2=1 then 1 else 0)*selectionBudget host p input.initial.length cap+controlBudget cap+4 := by
          simpa only [decide_eq_true_eq] using
            SEAAtkinFrobeniusStepBounds.complete_cost host p cap input bit (decide (iterations%2=1)) accumulator state ready accBound safe length bitBound
        have bitWork := SchoofBinaryPowerWork.bit_cost_bound iterations cap (by omega)
        have increment := read_cost bit 1 cap (by omega) (by omega)
        rw [scan,ite_eq_right zero]
        refine ⟨later.1,later.2.1,?_⟩
        let tail := scan host p input (bit+1) (iterations/2) current.value current.state
        change tail.cost+current.cost+SchoofBinaryPowerWork.bitCost iterations+readCost bit 1+3≤
          (current.extensions+tail.extensions)*growthBudget host p input.initial.length cap+
            ((if iterations%2=1 then 1 else 0)+tail.selected)*selectionBudget host p input.initial.length cap+
              iterations.size*roundBudget cap+1
        have laterCost : tail.cost≤tail.extensions*growthBudget host p input.initial.length cap+
          tail.selected*selectionBudget host p input.initial.length cap+(iterations/2).size*roundBudget cap+1 := later.2.2
        simp only [Nat.add_mul]
        rw [size,Nat.add_mul,Nat.one_mul]
        unfold roundBudget at *
        omega

theorem complete_cost (host : Bool) (p cap : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (iterations : Nat) (state : Runtime) (length : state.powers.length≤cap) (within : iterations.size≤cap)
    (safe : BoundedRuntime p input.initial.length state) :
    (scan host p input 0 iterations x state).cost≤
      (max state.powers.length iterations.size-state.powers.length)*growthBudget host p input.initial.length cap+
        SchoofBinaryPowerWork.ones iterations*selectionBudget host p input.initial.length cap+
          iterations.size*roundBudget cap+1 := by
  have actual := (closed host p cap input 0 iterations x state (Nat.zero_le _) length
    (by simpa only [Nat.zero_add] using within) (x_bound p _ input.large) safe).2.2
  have balance := extensions_balance host p input 0 iterations x state
  have finalLength := length_max host p input 0 iterations x state (Nat.zero_le _)
  have extensionCount : (scan host p input 0 iterations x state).extensions=
      max state.powers.length iterations.size-state.powers.length := by
    simp only [Nat.zero_add] at finalLength
    omega
  simpa only [extensionCount,selected_exact] using actual

end Cryptopals.SEAAtkinFrobeniusScanBounds
