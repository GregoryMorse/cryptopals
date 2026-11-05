import SEAAtkinFrobeniusStepBounds

set_option autoImplicit false
set_option Elab.async false

/-! The integer-driven low-first loop, including every shift, zero bit,
selected composition, cache append, index read and terminal test. -/
namespace Cryptopals.SEAAtkinFrobeniusScanWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofSignedProductWork SchoofModularProductWork
open SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusStepWork

structure Report where
  state : Runtime
  value : List Int
  cost : Nat
  extensions : Nat
  selected : Nat
  rounds : Nat

noncomputable def scan (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) : Report :=
  if iterations=0 then ⟨state,accumulator,1,0,0,0⟩ else
    let current := step host p input bit (decide (iterations%2=1)) accumulator state
    let later := scan host p input (bit+1) (iterations/2) current.value current.state
    ⟨later.state,later.value,later.cost+current.cost+SchoofBinaryPowerWork.bitCost iterations+readCost bit 1+3,
      current.extensions+later.extensions,(if iterations%2=1 then 1 else 0)+later.selected,later.rounds+1⟩
termination_by iterations
decreasing_by omega

theorem zero_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit : Nat) (accumulator : List Int) (state : Runtime) :
    scan host p input bit 0 accumulator state=⟨state,accumulator,1,0,0,0⟩ := by
  simp only [scan,↓reduceIte]

theorem rounds_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) :
    (scan host p input bit iterations accumulator state).rounds=iterations.size := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations; simp only [zero_exact,Nat.size_zero]
      · rw [scan,ite_eq_right zero]
        dsimp only
        rw [ih (iterations/2) (by omega)]
        exact (SchoofBinaryPowerWork.size_half iterations zero).symm

theorem selected_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) :
    (scan host p input bit iterations accumulator state).selected=SchoofBinaryPowerWork.ones iterations := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations; simp only [zero_exact,SchoofBinaryPowerWork.ones,↓reduceIte]
      · rw [scan,ite_eq_right zero]
        dsimp only
        rw [ih (iterations/2) (by omega)]
        conv_rhs => rw [SchoofBinaryPowerWork.ones,ite_eq_right zero]
        omega

theorem length_max (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) (ready : bit≤state.powers.length) :
    (scan host p input bit iterations accumulator state).state.powers.length=max state.powers.length (bit+iterations.size) := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations
        simp only [zero_exact,Nat.size_zero,Nat.add_zero]
        omega
      · let current := step host p input bit (decide (iterations%2=1)) accumulator state
        have currentReady : bit+1≤current.state.powers.length :=
          SEAAtkinFrobeniusStepBounds.ready_after host p input bit _ accumulator state ready
        have currentLength : current.state.powers.length=max state.powers.length (bit+1) :=
          SEAAtkinFrobeniusStepBounds.length_max host p input bit _ accumulator state ready
        have later := ih (iterations/2) (by omega) (bit+1) current.value current.state currentReady
        have size := SchoofBinaryPowerWork.size_half iterations zero
        rw [scan,ite_eq_right zero]
        change (scan host p input (bit+1) (iterations/2) current.value current.state).state.powers.length=_
        rw [later]
        omega

theorem extensions_balance (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) :
    (scan host p input bit iterations accumulator state).state.powers.length=
      state.powers.length+(scan host p input bit iterations accumulator state).extensions := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations; simp only [zero_exact,Nat.add_zero]
      · let current := step host p input bit (decide (iterations%2=1)) accumulator state
        have currentLength : current.state.powers.length=state.powers.length+current.extensions :=
          SEAAtkinFrobeniusStepWork.length_exact host p input bit _ accumulator state
        have later := ih (iterations/2) (by omega) (bit+1) current.value current.state
        rw [scan,ite_eq_right zero]
        change (scan host p input (bit+1) (iterations/2) current.value current.state).state.powers.length=
          state.powers.length+(current.extensions+(scan host p input (bit+1) (iterations/2) current.value current.state).extensions)
        omega

theorem reciprocal (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bit iterations : Nat) (accumulator : List Int) (state : Runtime) (correct : Reciprocal p input.initial state.cache) :
    Reciprocal p input.initial (scan host p input bit iterations accumulator state).state.cache := by
  induction iterations using Nat.strong_induction_on generalizing bit accumulator state with
  | h iterations ih =>
      by_cases zero : iterations=0
      · subst iterations; simpa only [zero_exact] using correct
      · let current := step host p input bit (decide (iterations%2=1)) accumulator state
        have currentCorrect : Reciprocal p input.initial current.state.cache :=
          SEAAtkinFrobeniusStepBounds.reciprocal host p input bit _ accumulator state correct
        have later := ih (iterations/2) (by omega) (bit+1) current.value current.state currentCorrect
        rw [scan,ite_eq_right zero]
        exact later

end Cryptopals.SEAAtkinFrobeniusScanWork
