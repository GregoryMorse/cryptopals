import SchoofBinaryPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! The source binary schedule that skips the square after the final
shift. The extra shifted-exponent test, exact calls and all controls are
included. Multiplication remains an actual operation, not a cost oracle. -/
namespace Cryptopals.SEAShortBinaryPowerWork

open SchoofSchoolbookWork
open SchoofBinaryPowerWork (Step Report)

def bitCost (exponent : Nat) : Nat :=
  SchoofBinaryPowerWork.bitCost exponent+charge ((exponent/2 : Nat) : Int) 0+3

def bitBudget (bits : Nat) : Nat :=
  SchoofBinaryPowerWork.bitBudget bits+(bits+1)^2+3

theorem bit_cost_bound (exponent bits : Nat) (bounded : exponent.size≤bits) :
    bitCost exponent≤bitBudget bits := by
  have first := SchoofBinaryPowerWork.bit_cost_bound exponent bits bounded
  have halfBits := (Nat.size_le_size (Nat.div_le_self exponent 2)).trans bounded
  have last := SchoofSubtractionRowWork.charge_of_sizes ((exponent/2 : Nat) : Int) 0 bits 0
    (by simpa only [Int.natAbs_natCast] using halfBits) (by decide)
  simp only [Nat.add_zero] at last
  unfold bitCost bitBudget
  omega

def loop {R : Type} (multiply : R→R→Step R Unit) (exponent : Nat) (acc base : R) : Report R Unit :=
  if exponent=0 then ⟨acc,base,(),0,0,1⟩ else
    let first := if exponent%2=1 then multiply acc base else ⟨acc,(),0⟩
    if exponent/2=0 then
      ⟨first.value,base,(),1,(if exponent%2=1 then 1 else 0),first.cost+bitCost exponent+1⟩
    else
      let squared := multiply base base
      let later := loop multiply (exponent/2) first.value squared.value
      ⟨later.value,later.base,(),later.rounds+1,later.calls+(if exponent%2=1 then 1 else 0)+1,
        later.cost+first.cost+squared.cost+bitCost exponent⟩
termination_by exponent
decreasing_by omega

theorem zero_exact {R : Type} (multiply : R→R→Step R Unit) (acc base : R) :
    loop multiply 0 acc base=⟨acc,base,(),0,0,1⟩ := by simp only [loop,↓reduceIte]

theorem one_exact {R : Type} (multiply : R→R→Step R Unit) (acc base : R) :
    loop multiply 1 acc base=⟨(multiply acc base).value,base,(),1,1,(multiply acc base).cost+bitCost 1+1⟩ := by
  rw [loop]
  rfl

theorem rounds_exact {R : Type} (multiply : R→R→Step R Unit) (exponent : Nat) (acc base : R) :
    (loop multiply exponent acc base).rounds=exponent.size := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,Nat.size_zero]
      · by_cases final : exponent/2=0
        · have one : exponent=1 := by omega
          subst exponent
          simp only [one_exact,Nat.size_one]
        · rw [loop,ite_eq_right zero,ite_eq_right final]
          dsimp only
          rw [ih (exponent/2) (by omega)]
          exact (SchoofBinaryPowerWork.size_half exponent zero).symm

theorem calls_exact {R : Type} (multiply : R→R→Step R Unit) (exponent : Nat) (acc base : R) :
    (loop multiply exponent acc base).calls=exponent.size+SchoofBinaryPowerWork.ones exponent-1 := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,Nat.size_zero,SchoofBinaryPowerWork.ones,↓reduceIte,Nat.zero_add,Nat.zero_sub]
      · by_cases final : exponent/2=0
        · have one : exponent=1 := by omega
          subst exponent
          norm_num [one_exact,SchoofBinaryPowerWork.ones]
        · have size := SchoofBinaryPowerWork.size_half exponent zero
          have halfSize := SchoofBinaryPowerWork.size_half (exponent/2) final
          rw [loop,ite_eq_right zero,ite_eq_right final]
          dsimp only
          rw [ih (exponent/2) (by omega)]
          conv_rhs => rw [SchoofBinaryPowerWork.ones,ite_eq_right zero]
          split_ifs <;> omega

theorem calls_bound {R : Type} (multiply : R→R→Step R Unit) (exponent bits : Nat)
    (within : exponent.size≤bits) (acc base : R) :
    (loop multiply exponent acc base).calls≤2*bits-1 := by
  rw [calls_exact]
  have := SchoofBinaryPowerWork.ones_bound exponent
  omega

theorem erases {R : Type} (multiply : R→R→Step R Unit) (manual : R→R→R)
    (same : ∀ left right,(multiply left right).value=manual left right)
    (exponent : Nat) (acc base : R) :
    (loop multiply exponent acc base).value=SchoofSourceBinaryPower.loop manual exponent acc base := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,SchoofSourceBinaryPower.loop,↓reduceIte]
      · by_cases final : exponent/2=0
        · have one : exponent=1 := by omega
          subst exponent
          rw [one_exact,SchoofSourceBinaryPower.loop]
          norm_num only
          rw [SchoofSourceBinaryPower.loop]
          simpa only [↓reduceIte] using same acc base
        · rw [loop,ite_eq_right zero,ite_eq_right final]
          dsimp only
          rw [ih (exponent/2) (by omega),same]
          conv_rhs => rw [SchoofSourceBinaryPower.loop,ite_eq_right zero]
          split_ifs <;> simp only [same]

theorem bounded_cost {R : Type} (multiply : R→R→Step R Unit) (bounded : R→Prop) (unit bits : Nat)
    (closed : ∀ left right,bounded left→bounded right→bounded (multiply left right).value ∧ (multiply left right).cost≤unit)
    (exponent : Nat) (within : exponent.size≤bits) (acc base : R) (ha : bounded acc) (hb : bounded base) :
    let final := loop multiply exponent acc base
    bounded final.value ∧ bounded final.base ∧
      final.cost≤final.calls*unit+final.rounds*bitBudget bits+1 := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simp only [zero_exact,Nat.zero_mul,Nat.zero_add]; exact ⟨ha,hb,Nat.le_refl _⟩
      · let first := if exponent%2=1 then multiply acc base else (⟨acc,(),0⟩ : Step R Unit)
        have firstProperties : bounded first.value ∧ first.cost≤(if exponent%2=1 then 1 else 0)*unit := by
          dsimp only [first]
          split
          · simpa only [Nat.one_mul] using closed acc base ha hb
          · exact ⟨ha,by simp⟩
        have bitWork := bit_cost_bound exponent bits within
        by_cases final : exponent/2=0
        · rw [loop,ite_eq_right zero,ite_eq_left final]
          dsimp only
          refine ⟨firstProperties.1,hb,?_⟩
          simpa only [Nat.one_mul] using Nat.add_le_add_right (Nat.add_le_add firstProperties.2 bitWork) 1
        · let squared := multiply base base
          have squareProperties := closed base base hb hb
          have squareCost : squared.cost≤unit := squareProperties.2
          have halfBits := (Nat.size_le_size (Nat.div_le_self exponent 2)).trans within
          have later := ih (exponent/2) (by omega) halfBits first.value squared.value firstProperties.1 squareProperties.1
          rw [loop,ite_eq_right zero,ite_eq_right final]
          dsimp only
          refine ⟨later.1,later.2.1,?_⟩
          have paid := later.2.2
          change (loop multiply (exponent/2) first.value squared.value).cost+first.cost+squared.cost+bitCost exponent≤
            ((loop multiply (exponent/2) first.value squared.value).calls+(if exponent%2=1 then 1 else 0)+1)*unit+
              ((loop multiply (exponent/2) first.value squared.value).rounds+1)*bitBudget bits+1
          simp only [Nat.add_mul,Nat.one_mul]
          omega

def budget (unit bits : Nat) : Nat := (2*bits-1)*unit+bits*bitBudget bits+1

theorem complete_cost {R : Type} (multiply : R→R→Step R Unit) (bounded : R→Prop) (unit bits : Nat)
    (closed : ∀ left right,bounded left→bounded right→bounded (multiply left right).value ∧ (multiply left right).cost≤unit)
    (exponent : Nat) (within : exponent.size≤bits) (acc base : R) (ha : bounded acc) (hb : bounded base) :
    (loop multiply exponent acc base).cost≤budget unit bits := by
  have paid := (bounded_cost multiply bounded unit bits closed exponent within acc base ha hb).2.2
  have calls := Nat.mul_le_mul_right unit (calls_bound multiply exponent bits within acc base)
  have rounds := Nat.mul_le_mul_right (bitBudget bits) within
  rw [rounds_exact] at paid
  unfold budget
  omega

theorem accumulator_property {R : Type} (multiply : R→R→Step R Unit) (property : R→Prop)
    (closed : ∀ left right,property (multiply left right).value) (exponent : Nat) (acc base : R) (ha : property acc) :
    property (loop multiply exponent acc base).value := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases zero : exponent=0
      · subst exponent; simpa only [zero_exact] using ha
      · let first := if exponent%2=1 then multiply acc base else (⟨acc,(),0⟩ : Step R Unit)
        have next : property first.value := by dsimp only [first]; split; exact closed acc base; exact ha
        by_cases final : exponent/2=0
        · rw [loop,ite_eq_right zero,ite_eq_left final]
          exact next
        · rw [loop,ite_eq_right zero,ite_eq_right final]
          exact ih (exponent/2) (by omega) first.value (multiply base base).value next

theorem positive_result_property {R : Type} (multiply : R→R→Step R Unit) (property : R→Prop)
    (closed : ∀ left right,property (multiply left right).value) (exponent : Nat) (positive : 0<exponent) (acc base : R) :
    property (loop multiply exponent acc base).value := by
  induction exponent using Nat.strong_induction_on generalizing acc base with
  | h exponent ih =>
      by_cases final : exponent/2=0
      · have one : exponent=1 := by omega
        subst exponent
        simpa only [one_exact] using closed acc base
      · let first := if exponent%2=1 then multiply acc base else (⟨acc,(),0⟩ : Step R Unit)
        rw [loop,ite_eq_right (by omega : exponent≠0),ite_eq_right final]
        exact ih (exponent/2) (by omega) (by omega) first.value (multiply base base).value

end Cryptopals.SEAShortBinaryPowerWork
