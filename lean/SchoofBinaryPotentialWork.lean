import SchoofBinaryPowerWork

set_option autoImplicit false

/-! State-potential telescoping for the exact cached binary schedule.
An expensive first cache fill is charged once, while unused potential
remains on the final state. Actual multiplication counts are retained. -/
namespace Cryptopals.SchoofBinaryPotentialWork

open SchoofBinaryPowerWork

theorem bounded_cost {R S : Type} (multiply : R → R → S → Step R S)
    (bounded : R → Prop) (valid : S → Prop) (potential : S → Nat) (unit exponentBits : Nat)
    (closed : ∀ left right state, bounded left → bounded right → valid state →
      bounded (multiply left right state).value ∧ valid (multiply left right state).state ∧
        (multiply left right state).cost+potential (multiply left right state).state ≤ unit+potential state)
    (exponent : Nat) (within : exponent.size ≤ exponentBits) (acc base : R) (state : S)
    (accBound : bounded acc) (baseBound : bounded base) (stateValid : valid state) :
    let final := loop multiply exponent acc base state
    bounded final.value ∧ bounded final.base ∧ valid final.state ∧
      final.cost+potential final.state ≤ final.calls*unit+exponent.size*bitBudget exponentBits+1+potential state := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent
        simp only [zero_exact,Nat.size_zero,Nat.zero_mul,Nat.zero_add]
        exact ⟨accBound,baseBound,stateValid,le_refl _⟩
      · let first := if exponent%2=1 then multiply acc base state else (⟨acc,state,0⟩ : Step R S)
        have firstProperties : bounded first.value ∧ valid first.state ∧
            first.cost+potential first.state ≤ (if exponent%2=1 then 1 else 0)*unit+potential state := by
          dsimp only [first]
          split
          · simpa only [Nat.one_mul] using closed acc base state accBound baseBound stateValid
          · exact ⟨accBound,stateValid,by simp only [Nat.zero_add,Nat.zero_mul,le_refl]⟩
        let squared := multiply base base first.state
        have squareProperties := closed base base first.state baseBound baseBound firstProperties.2.1
        have squareCost : squared.cost+potential squared.state ≤ unit+potential first.state := squareProperties.2.2
        have size := size_half exponent zero
        have later := ih (exponent/2) (by omega) (by omega) first.value squared.value squared.state
          firstProperties.1 squareProperties.1 squareProperties.2.1
        have bitWork := bit_cost_bound exponent exponentBits within
        let tail := loop multiply (exponent/2) first.value squared.value squared.state
        have remaining : tail.cost+potential tail.state ≤
            tail.calls*unit+(exponent/2).size*bitBudget exponentBits+1+potential squared.state := later.2.2.2
        have total : tail.cost+first.cost+squared.cost+bitCost exponent+potential tail.state ≤
            (tail.calls+(if exponent%2=1 then 1 else 0)+1)*unit+
              exponent.size*bitBudget exponentBits+1+potential state := by
          rw [size]
          simp only [Nat.add_mul,Nat.one_mul]
          omega
        rw [loop,ite_eq_right zero]
        exact ⟨later.1,later.2.1,later.2.2.1,total⟩

theorem uniform_cost {R S : Type} (multiply : R → R → S → Step R S)
    (bounded : R → Prop) (valid : S → Prop) (potential : S → Nat) (unit exponentBits : Nat)
    (closed : ∀ left right state, bounded left → bounded right → valid state →
      bounded (multiply left right state).value ∧ valid (multiply left right state).state ∧
        (multiply left right state).cost+potential (multiply left right state).state ≤ unit+potential state)
    (exponent : Nat) (within : exponent.size ≤ exponentBits) (acc base : R) (state : S)
    (accBound : bounded acc) (baseBound : bounded base) (stateValid : valid state) :
    let final := loop multiply exponent acc base state
    final.cost+potential final.state ≤ exponentBits*(2*unit+bitBudget exponentBits)+1+potential state := by
  have actual := (bounded_cost multiply bounded valid potential unit exponentBits closed exponent within
    acc base state accBound baseBound stateValid).2.2.2
  have callCount := (calls_bound multiply exponent acc base state).trans (Nat.mul_le_mul_left 2 within)
  have callWork := Nat.mul_le_mul_right unit callCount
  have bitWork := Nat.mul_le_mul_right (bitBudget exponentBits) within
  have combined : (loop multiply exponent acc base state).calls*unit+exponent.size*bitBudget exponentBits ≤
      exponentBits*(2*unit+bitBudget exponentBits) := by
    calc
      _ ≤ (2*exponentBits)*unit+exponentBits*bitBudget exponentBits := Nat.add_le_add callWork bitWork
      _ = _ := by ring
  omega

end Cryptopals.SchoofBinaryPotentialWork
