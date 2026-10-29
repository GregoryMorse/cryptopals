import SEATonelliUpdateWork

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Once-only composition of the literal squaring search and Tonelli
update. The work theorem covers every state and every rejecting prefix;
the algebraic invariant is needed only for the separate recovery theorem. -/
namespace Cryptopals.SEATonelliOuterWork

open SchoofCrtStepWork SEAModularRootPowerWork

structure Report (p : Nat) where
  value : Option (ZMod p × Nat)
  work : Nat

def guardCost (p : Nat) [Fact (Nat.Prime p)] (residue : ZMod p) : Nat :=
  charge (residue.val : Int) 1+2

def checkCost (exponent index : Nat) : Nat := charge exponent index+3
def guardBudget (p : Nat) : Nat := controlUnit p+2
def checkBudget (p : Nat) : Nat := controlUnit p+3

def roundBudget (p : Nat) : Nat := guardBudget p+
  (p.size+1)*SEATonelliSearchWork.rowBudget p+checkBudget p+SEATonelliUpdateWork.budget p

def loop (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) : Report p :=
  if state.residue=1 then ⟨some (state.root,0),guardCost p state.residue⟩
  else
    let searched := SEATonelliSearchWork.search p state.exponent state.exponent state.residue 0
    match searched.value with
    | none => ⟨none,guardCost p state.residue+searched.work+checkCost state.exponent state.exponent⟩
    | some index => if _within : index < state.exponent then
        let next := SEATonelliUpdateWork.update csharp p state index
        let later := loop csharp p next.value
        ⟨later.value.map (fun result => (result.1,result.2+1)),
          guardCost p state.residue+searched.work+checkCost state.exponent index+next.work+later.work⟩
      else ⟨none,guardCost p state.residue+searched.work+checkCost state.exponent index⟩
termination_by state.exponent
decreasing_by exact _within

theorem search_first_index (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) :
    (SEATonelliSearchWork.search p state.exponent state.exponent state.residue 0).value=
      SEATonelliLoop59.firstIndex state.residue state.exponent 0 := by
  rw [SEATonelliSearchWork.search_erasure]
  simpa only [pow_zero,pow_one] using
    SEATonelliLoop59.square_search_eq state.residue state.exponent 0

theorem loop_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) :
    (loop csharp p state).value=SEATonelliLoop59.run state := by
  induction state using (measure (fun s : SEATonelliStep59.State (ZMod p) => s.exponent)).wf.induction with
  | h state ih =>
    rw [loop,SEATonelliLoop59.run]
    split
    · rfl
    · dsimp only
      rw [search_first_index]
      cases found : SEATonelliLoop59.firstIndex state.residue state.exponent 0 with
      | none => rfl
      | some index =>
        dsimp only
        by_cases within : index < state.exponent
        · simp only [dite_eq_left within]
          change (loop csharp p (SEATonelliStep59.step state index)).value.map _ = _
          rw [ih _ within]
        · simp only [dite_eq_right within]

theorem guard_cost (p : Nat) [Fact (Nat.Prime p)] (residue : ZMod p) :
    guardCost p residue ≤ guardBudget p := by
  have small : (1 : Int).natAbs.size ≤ p.size := by change 1 ≤ p.size; have := modulus_bits p; omega
  have cost := charge_bound (residue.val : Int) 1 p.size
    (by simpa only [Int.natAbs_natCast] using field_bits p residue) small
  unfold guardCost guardBudget controlUnit
  omega

theorem check_cost (p exponent index : Nat) (he : exponent ≤ p.size) (hi : index ≤ exponent) :
    checkCost exponent index ≤ checkBudget p := by
  have cost := charge_bound exponent index p.size
    (by simpa only [Int.natAbs_natCast] using (SEATonelliHalvingWork.size_le_value exponent).trans he)
    (by simpa only [Int.natAbs_natCast] using (SEATonelliHalvingWork.size_le_value index).trans (hi.trans he))
  unfold checkCost checkBudget controlUnit
  omega

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (bounded : state.exponent ≤ p.size) :
    (loop csharp p state).work ≤ (state.exponent+1)*roundBudget p := by
  induction state using (measure (fun s : SEATonelliStep59.State (ZMod p) => s.exponent)).wf.induction with
  | h state ih =>
    have guards := guard_cost p state.residue
    have searches := SEATonelliSearchWork.initial_search_cost p state.exponent state.residue bounded
    have here : guardBudget p ≤ roundBudget p := by unfold roundBudget; omega
    rw [loop]
    split
    · change guardCost p state.residue ≤ _
      exact (guards.trans here).trans (Nat.le_mul_of_pos_left _ (by omega))
    · dsimp only
      cases found : (SEATonelliSearchWork.search p state.exponent state.exponent state.residue 0).value with
      | none =>
        dsimp only
        have checks := check_cost p state.exponent state.exponent bounded (Nat.le_refl _)
        have row : guardCost p state.residue+
            (SEATonelliSearchWork.search p state.exponent state.exponent state.residue 0).work+
            checkCost state.exponent state.exponent ≤ roundBudget p := by
          unfold roundBudget
          omega
        exact row.trans (Nat.le_mul_of_pos_left _ (by omega))
      | some index =>
        dsimp only
        have within : index < state.exponent := by
          have result := SEATonelliSearchWork.search_some_bounds p state.exponent state.exponent 0 index state.residue found
          omega
        rw [dite_eq_left within]
        dsimp only
        have checks := check_cost p state.exponent index bounded within.le
        have update := SEATonelliUpdateWork.complete_cost csharp p state index within bounded
        have nextBound : (SEATonelliUpdateWork.update csharp p state index).value.exponent ≤ p.size := by
          rw [SEATonelliUpdateWork.update_exponent]; omega
        have later := ih (SEATonelliUpdateWork.update csharp p state index).value within nextBound
        have laterBudget : (index+1)*roundBudget p ≤ state.exponent*roundBudget p :=
          Nat.mul_le_mul_right _ (by omega)
        rw [SEATonelliUpdateWork.update_exponent] at later
        simp only [Nat.add_mul,Nat.one_mul]
        unfold roundBudget at *
        omega

theorem initial_loop_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (bounded : state.exponent ≤ p.size) :
    (loop csharp p state).work ≤ (p.size+1)*roundBudget p :=
  (complete_cost csharp p state bounded).trans (Nat.mul_le_mul_right _ (by omega))

theorem invariant_recovery (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (value : ZMod p) (state : SEATonelliStep59.State (ZMod p))
    (valid : SEATonelliStep59.Invariant value state) :
    ∃ root updates, (loop csharp p state).value=some (root,updates) ∧
      root^2=value ∧ updates < state.exponent := by
  rw [loop_erasure]
  exact SEATonelliLoop59.run_complete value state valid

end Cryptopals.SEATonelliOuterWork
