import SEATonelliStep59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! The literal bounded squaring search and decreasing Tonelli-Shanks
outer loop. On its algebraic invariant the search never exhausts, every
update is legal, and at most exponent-1 updates return a verified root. -/
namespace Cryptopals.SEATonelliLoop59

open SEATonelliStep59

variable {F : Type*} [Field F] [DecidableEq F]

def firstIndex (value : F) : Nat → Nat → Option Nat
  | 0, _ => none
  | remaining+1, start => if value^(2^start)=1 then some start
      else firstIndex value remaining (start+1)

def squareSearch : Nat → F → Nat → Option Nat
  | 0, _, _ => none
  | remaining+1, square, index => if square=1 then some index
      else squareSearch remaining (square*square) (index+1)

theorem square_search_eq (value : F) (remaining start : Nat) :
    squareSearch remaining (value^(2^start)) start=firstIndex value remaining start := by
  induction remaining generalizing start with
  | zero => rfl
  | succ remaining ih =>
    rw [squareSearch,firstIndex]
    split_ifs
    · rfl
    · rw [← pow_two,square_power_succ]
      exact ih (start+1)

theorem first_index_some (value : F) (remaining start index : Nat)
    (returned : firstIndex value remaining start=some index) :
    start ≤ index ∧ index < start+remaining ∧ value^(2^index)=1 ∧
      ∀ j, start ≤ j → j < index → value^(2^j)≠1 := by
  induction remaining generalizing start with
  | zero => simp [firstIndex] at returned
  | succ remaining ih =>
    by_cases atStart : value^(2^start)=1
    · have same : start=index := Option.some.inj (by simpa only [firstIndex,ite_eq_left atStart] using returned)
      subst index
      exact ⟨le_rfl,by omega,atStart,by intros; omega⟩
    · have next : firstIndex value remaining (start+1)=some index := by
        simpa only [firstIndex,ite_eq_right atStart] using returned
      obtain ⟨lower,upper,atIndex,first⟩ := ih (start+1) next
      refine ⟨by omega,by omega,atIndex,?_⟩
      intro j after before
      by_cases equal : j=start
      · simpa only [equal] using atStart
      · exact first j (by omega) before

theorem first_index_exists (value : F) (remaining start : Nat)
    (existsIndex : ∃ j, start ≤ j ∧ j < start+remaining ∧ value^(2^j)=1) :
    ∃ index, firstIndex value remaining start=some index := by
  induction remaining generalizing start with
  | zero => obtain ⟨j,lower,upper,_⟩ := existsIndex; omega
  | succ remaining ih =>
    by_cases atStart : value^(2^start)=1
    · exact ⟨start,by rw [firstIndex,ite_eq_left atStart]⟩
    · obtain ⟨j,lower,upper,atIndex⟩ := existsIndex
      have different : j≠start := by intro same; subst j; exact atStart atIndex
      obtain ⟨index,returned⟩ := ih (start+1) ⟨j,by omega,by omega,atIndex⟩
      exact ⟨index,by rw [firstIndex,ite_eq_right atStart,returned]⟩

theorem invariant_search (value : F) (state : State F) (valid : Invariant value state)
    (unfinished : state.residue≠1) :
    ∃ index, firstIndex state.residue state.exponent 0=some index ∧
      0 < index ∧ index < state.exponent ∧
      state.residue^(2^index)=1 ∧ state.residue^(2^(index-1))≠1 := by
  obtain ⟨index,returned⟩ := first_index_exists state.residue state.exponent 0
    ⟨state.exponent-1,by omega,by have := valid.positive; omega,valid.residueHalf⟩
  obtain ⟨_,upper,atIndex,first⟩ := first_index_some state.residue state.exponent 0 index returned
  have positive : 0 < index := by
    by_contra zero
    have equal : index=0 := by omega
    simp only [equal,pow_zero,pow_one] at atIndex
    exact unfinished atIndex
  exact ⟨index,returned,positive,by omega,atIndex,first (index-1) (by omega) (by omega)⟩

def run (state : State F) : Option (F × Nat) :=
  if state.residue=1 then some (state.root,0)
  else match firstIndex state.residue state.exponent 0 with
  | none => none
  | some index => if within : index < state.exponent then
      (run (step state index)).map (fun result => (result.1,result.2+1))
    else none
termination_by state.exponent
decreasing_by exact within

theorem run_complete (value : F) (state : State F) (valid : Invariant value state) :
    ∃ root updates, run state=some (root,updates) ∧ root^2=value ∧ updates < state.exponent := by
  induction state using (measure (fun s : State F => s.exponent)).wf.induction with
  | h state ih =>
    by_cases finished : state.residue=1
    · exact ⟨state.root,0,by rw [run,ite_eq_left finished],finished_root value state valid finished,valid.positive⟩
    · obtain ⟨index,returned,positive,within,atIndex,first⟩ := invariant_search value state valid finished
      have nextValid := step_invariant value state valid index positive within atIndex first
      obtain ⟨root,updates,completed,square,bound⟩ := ih (step state index) within nextValid
      refine ⟨root,updates+1,?_,square,?_⟩
      · rw [run,ite_eq_right finished,returned]
        simp only [dite_eq_left within,completed,Option.map_some]
      · change updates < index at bound
        omega

theorem run_ne_none (value : F) (state : State F) (valid : Invariant value state) : run state≠none := by
  obtain ⟨root,updates,returned,_,_⟩ := run_complete value state valid
  rw [returned]
  exact Option.some_ne_none _

end Cryptopals.SEATonelliLoop59
