import SchoofSourceBinaryPower
import SchoofSubtractionRowWork
import Mathlib.Data.Nat.Size

set_option autoImplicit false

/-! The exact state-threaded native binary schedule. The last square is
retained; exponent tests, parity/shift work and the terminal test are
charged in addition to every actual multiplication. -/
namespace Cryptopals.SchoofBinaryPowerWork

open SchoofSchoolbookWork

structure Step (R S : Type) where
  value : R
  state : S
  cost : Nat

structure Report (R S : Type) where
  value : R
  base : R
  state : S
  rounds : Nat
  calls : Nat
  cost : Nat

def bitCost (exponent : Nat) : Nat :=
  charge exponent 0+charge exponent 2+charge exponent 1+exponent.size+6

def bitBudget (bits : Nat) : Nat := (bits+1)^2+(bits+3)^2+(bits+2)^2+bits+6

theorem bit_cost_bound (exponent bits : Nat) (bounded : exponent.size ≤ bits) :
    bitCost exponent ≤ bitBudget bits := by
  have tests := SchoofSubtractionRowWork.charge_of_sizes (exponent:Int) 0 bits 0 bounded (by decide)
  have shift := SchoofSubtractionRowWork.charge_of_sizes (exponent:Int) 2 bits 2 bounded (by decide)
  have parity := SchoofSubtractionRowWork.charge_of_sizes (exponent:Int) 1 bits 1 bounded (by decide)
  unfold bitCost bitBudget
  have two : bits+2+1=bits+3 := by omega
  have one : bits+1+1=bits+2 := by omega
  simp only [Nat.add_zero] at tests
  rw [two] at shift
  rw [one] at parity
  omega

theorem size_half (exponent : Nat) (nonzero : exponent≠0) :
    exponent.size=(exponent/2).size+1 := by
  by_cases odd : exponent%2=1
  · have equation : Nat.bit true (exponent/2)=exponent := by simp only [Nat.bit_val,Bool.toNat_true]; omega
    have size := Nat.size_bit (b:=true) (n:=exponent/2) (by rw [equation]; exact nonzero)
    simpa only [equation,Nat.succ_eq_add_one] using size
  · have equation : Nat.bit false (exponent/2)=exponent := by simp only [Nat.bit_val,Bool.toNat_false]; omega
    have size := Nat.size_bit (b:=false) (n:=exponent/2) (by rw [equation]; exact nonzero)
    simpa only [equation,Nat.succ_eq_add_one] using size

def ones (exponent : Nat) : Nat :=
  if exponent=0 then 0 else ones (exponent/2)+(if exponent%2=1 then 1 else 0)
termination_by exponent
decreasing_by omega

theorem ones_bound (exponent : Nat) : ones exponent ≤ exponent.size := by
  induction exponent using Nat.strong_induction_on with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [ones,↓reduceIte,Nat.size_zero,le_refl]
      · have smaller := ih (exponent/2) (by omega)
        have size := size_half exponent zero
        rw [ones,ite_eq_right zero]
        split <;> omega

def loop {R S : Type} (multiply : R → R → S → Step R S) (exponent : Nat) (acc base : R) (state : S) : Report R S :=
  if exponent=0 then ⟨acc,base,state,0,0,1⟩ else
    let first := if exponent%2=1 then multiply acc base state else ⟨acc,state,0⟩
    let squared := multiply base base first.state
    let later := loop multiply (exponent/2) first.value squared.value squared.state
    ⟨later.value,later.base,later.state,later.rounds+1,
      later.calls+(if exponent%2=1 then 1 else 0)+1,
      later.cost+first.cost+squared.cost+bitCost exponent⟩
termination_by exponent
decreasing_by omega

theorem zero_exact {R S : Type} (multiply : R → R → S → Step R S) (acc base : R) (state : S) :
    loop multiply 0 acc base state=⟨acc,base,state,0,0,1⟩ := by simp only [loop,↓reduceIte]

theorem rounds_exact {R S : Type} (multiply : R → R → S → Step R S)
    (exponent : Nat) (acc base : R) (state : S) : (loop multiply exponent acc base state).rounds=exponent.size := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,Nat.size_zero]
      · rw [loop,ite_eq_right zero]
        dsimp only
        rw [ih (exponent/2) (by omega)]
        exact (size_half exponent zero).symm

theorem calls_exact {R S : Type} (multiply : R → R → S → Step R S)
    (exponent : Nat) (acc base : R) (state : S) :
    (loop multiply exponent acc base state).calls=exponent.size+ones exponent := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,ones,↓reduceIte,Nat.size_zero,Nat.zero_add]
      · rw [loop,ite_eq_right zero]
        dsimp only
        rw [ih (exponent/2) (by omega)]
        conv_rhs => rw [ones,ite_eq_right zero]
        rw [size_half exponent zero]
        omega

theorem calls_bound {R S : Type} (multiply : R → R → S → Step R S)
    (exponent : Nat) (acc base : R) (state : S) :
    (loop multiply exponent acc base state).calls ≤ 2*exponent.size := by
  rw [calls_exact]
  have := ones_bound exponent
  omega

theorem state_preserved {R S : Type} (multiply : R → R → S → Step R S) (valid : S → Prop)
    (preserved : ∀ left right state, valid state → valid (multiply left right state).state)
    (exponent : Nat) (acc base : R) (state : S) (stateValid : valid state) :
    valid (loop multiply exponent acc base state).state := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simpa only [zero_exact] using stateValid
      · let first := if exponent%2=1 then multiply acc base state else (⟨acc,state,0⟩ : Step R S)
        have firstValid : valid first.state := by
          dsimp only [first]
          split
          · exact preserved acc base state stateValid
          · exact stateValid
        have squaredValid := preserved base base first.state firstValid
        have later := ih (exponent/2) (by omega) first.value (multiply base base first.state).value
          (multiply base base first.state).state squaredValid
        rw [loop,ite_eq_right zero]
        exact later

theorem erases {R S : Type} (multiply : R → R → S → Step R S) (manual : R → R → R)
    (valid : S → Prop)
    (preserved : ∀ left right state, valid state → valid (multiply left right state).state)
    (same : ∀ left right state, valid state → (multiply left right state).value=manual left right)
    (exponent : Nat) (acc base : R) (state : S) (stateValid : valid state) :
    (loop multiply exponent acc base state).value=SchoofSourceBinaryPower.loop manual exponent acc base := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,SchoofSourceBinaryPower.loop,↓reduceIte]
      · let first := if exponent%2=1 then multiply acc base state else (⟨acc,state,0⟩ : Step R S)
        have firstValid : valid first.state := by
          dsimp only [first]
          split
          · exact preserved acc base state stateValid
          · exact stateValid
        have firstValue : first.value=(if exponent%2=1 then manual acc base else acc) := by
          dsimp only [first]
          split
          · exact same acc base state stateValid
          · rfl
        have squaredValue := same base base first.state firstValid
        have squaredValid := preserved base base first.state firstValid
        have later := ih (exponent/2) (by omega) first.value (multiply base base first.state).value
          (multiply base base first.state).state squaredValid
        rw [loop,ite_eq_right zero]
        change (loop multiply (exponent/2) first.value (multiply base base first.state).value
          (multiply base base first.state).state).value=_
        rw [later,firstValue,squaredValue]
        conv_rhs => rw [SchoofSourceBinaryPower.loop,ite_eq_right zero]

theorem bounded_cost {R S : Type} (multiply : R → R → S → Step R S)
    (bounded : R → Prop) (valid : S → Prop) (unit exponentBits : Nat)
    (closed : ∀ left right state, bounded left → bounded right → valid state →
      bounded (multiply left right state).value ∧ valid (multiply left right state).state ∧ (multiply left right state).cost ≤ unit)
    (exponent : Nat) (within : exponent.size ≤ exponentBits)
    (acc base : R) (state : S) (accBound : bounded acc) (baseBound : bounded base) (stateValid : valid state) :
    let final := loop multiply exponent acc base state
    bounded final.value ∧ bounded final.base ∧ valid final.state ∧
      final.cost ≤ exponent.size*(2*unit+bitBudget exponentBits)+1 := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent
        simp only [zero_exact,Nat.size_zero,Nat.zero_mul,Nat.zero_add]
        exact ⟨accBound,baseBound,stateValid,le_refl _⟩
      · let first := if exponent%2=1 then multiply acc base state else (⟨acc,state,0⟩ : Step R S)
        have firstProperties : bounded first.value ∧ valid first.state ∧ first.cost ≤ unit := by
          dsimp only [first]
          split
          · exact closed acc base state accBound baseBound stateValid
          · exact ⟨accBound,stateValid,Nat.zero_le _⟩
        let squared := multiply base base first.state
        have squareProperties := closed base base first.state baseBound baseBound firstProperties.2.1
        have squareCost : squared.cost ≤ unit := squareProperties.2.2
        have size := size_half exponent zero
        have later := ih (exponent/2) (by omega) (by omega) first.value squared.value squared.state
          firstProperties.1 squareProperties.1 squareProperties.2.1
        have bitWork := bit_cost_bound exponent exponentBits within
        have total : (loop multiply (exponent/2) first.value squared.value squared.state).cost+
            first.cost+squared.cost+bitCost exponent ≤ exponent.size*(2*unit+bitBudget exponentBits)+1 := by
          have remaining := later.2.2.2
          rw [size,Nat.add_mul,Nat.one_mul]
          omega
        rw [loop,ite_eq_right zero]
        exact ⟨later.1,later.2.1,later.2.2.1,total⟩


theorem accumulator_property {R S : Type} (multiply : R → R → S → Step R S)
    (property : R → Prop) (closed : ∀ left right state, property (multiply left right state).value)
    (exponent : Nat) (acc base : R) (state : S) (initial : property acc) :
    property (loop multiply exponent acc base state).value := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simpa only [zero_exact] using initial
      · let first := if exponent%2=1 then multiply acc base state else (⟨acc,state,0⟩ : Step R S)
        have next : property first.value := by
          dsimp only [first]
          split
          · exact closed acc base state
          · exact initial
        have later := ih (exponent/2) (by omega) first.value (multiply base base first.state).value
          (multiply base base first.state).state next
        rw [loop,ite_eq_right zero]
        exact later


theorem positive_result_property {R S : Type} (multiply : R → R → S → Step R S)
    (property : R → Prop) (closed : ∀ left right state, property (multiply left right state).value)
    (exponent : Nat) (positive : 0<exponent) (acc base : R) (state : S) :
    property (loop multiply exponent acc base state).value := by
  induction exponent using Nat.strong_induction_on generalizing acc base state with
  | h exponent ih =>
      have nonzero : exponent≠0 := by omega
      let first := if exponent%2=1 then multiply acc base state else (⟨acc,state,0⟩ : Step R S)
      rw [loop,ite_eq_right nonzero]
      change property (loop multiply (exponent/2) first.value (multiply base base first.state).value
        (multiply base base first.state).state).value
      by_cases odd : exponent%2=1
      · have initial : property first.value := by simpa only [first,ite_eq_left odd] using closed acc base state
        exact accumulator_property multiply property closed (exponent/2) first.value (multiply base base first.state).value
          (multiply base base first.state).state initial
      · exact ih (exponent/2) (by omega) (by omega) first.value (multiply base base first.state).value
          (multiply base base first.state).state

end Cryptopals.SchoofBinaryPowerWork
