import SEACoefficientDirectLoopWork

set_option autoImplicit false
set_option Elab.async false

/-! Exact structural witnesses for the direct array stream. They retain
the actual scalar result and expose which single cell was written. Zero
and future cells are preserved without assuming a field recurrence. -/
namespace Cryptopals.SEACoefficientDirectStructure

open SEACoefficientDirectLoopWork

attribute [local irreducible] SEACoefficientRowsWork.seed SEACoefficientRowsWork.direct rows

theorem returned_seed_witness (csharp : Bool) (p index denominator : Nat) (parameter : Int)
    (before after : Cells) (returned : (seedStep csharp p index denominator parameter before).value=some after) :
    ∃ answer, (SEACoefficientRowsWork.seed csharp p denominator parameter).value=some answer ∧
      after=Function.update before index (answer 10) := by
  dsimp only [seedStep] at returned
  cases found : (SEACoefficientRowsWork.seed csharp p denominator parameter).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some answer =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    exact ⟨answer,rfl,returned.symm⟩

theorem returned_step_witness (csharp : Bool) (p index : Nat) (before after : Cells)
    (returned : (step csharp p index before).value=some after) :
    ∃ answer, (SEACoefficientRowsWork.direct csharp p index before).value=some answer ∧
      after=Function.update before index (answer 16) := by
  dsimp only [step] at returned
  cases found : (SEACoefficientRowsWork.direct csharp p index before).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some answer =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    exact ⟨answer,rfl,returned.symm⟩

theorem guarded_seed_entered (csharp : Bool) (p precision index denominator : Nat) (parameter : Int)
    (before after : Cells) (entered : index ≤ precision)
    (returned : (guardedSeed csharp p precision index denominator parameter before).value=some after) :
    (seedStep csharp p index denominator parameter before).value=some after := by
  simpa only [guardedSeed,ite_eq_left entered] using returned

theorem guarded_seed_skipped (csharp : Bool) (p precision index denominator : Nat) (parameter : Int)
    (before after : Cells) (skipped : precision < index)
    (returned : (guardedSeed csharp p precision index denominator parameter before).value=some after) : after=before := by
  have same : some before=some after := by
    simpa only [guardedSeed,ite_eq_right (by omega : ¬index ≤ precision)] using returned
  exact (Option.some.inj same).symm

theorem guarded_seed_untouched (csharp : Bool) (p precision index denominator : Nat) (parameter : Int)
    (before after : Cells) (returned : (guardedSeed csharp p precision index denominator parameter before).value=some after)
    (i : Nat) (different : i≠index) : after i=before i := by
  by_cases entered : index ≤ precision
  · obtain ⟨answer,_,rfl⟩ := returned_seed_witness csharp p index denominator parameter before after
      (guarded_seed_entered csharp p precision index denominator parameter before after entered returned)
    exact Function.update_of_ne different _ _
  · rw [guarded_seed_skipped csharp p precision index denominator parameter before after (by omega) returned]

theorem guarded_seed_future (csharp : Bool) (p precision index denominator : Nat) (parameter : Int)
    (before after : Cells) (returned : (guardedSeed csharp p precision index denominator parameter before).value=some after)
    (i : Nat) (future : precision < i) : after i=before i := by
  by_cases entered : index ≤ precision
  · exact guarded_seed_untouched csharp p precision index denominator parameter before after returned i (by omega)
  · rw [guarded_seed_skipped csharp p precision index denominator parameter before after (by omega) returned]

theorem prepare_witness (csharp : Bool) (p precision : Nat) (a b : Int) (after : Cells)
    (returned : (prepare csharp p precision a b).value=some after) :
    ∃ before, (guardedSeed csharp p precision 1 5 a initial).value=some before ∧
      (guardedSeed csharp p precision 2 7 b before).value=some after :=
  SEAWorkResult.returned_bind _ _ after returned

theorem prepare_zero (csharp : Bool) (p precision : Nat) (a b : Int) (after : Cells)
    (returned : (prepare csharp p precision a b).value=some after) : after 0=0 := by
  obtain ⟨before,first,second⟩ := prepare_witness csharp p precision a b after returned
  have left := guarded_seed_untouched csharp p precision 1 5 a initial before first 0 (by omega)
  have right := guarded_seed_untouched csharp p precision 2 7 b before after second 0 (by omega)
  exact right.trans left

theorem rows_zero (csharp : Bool) (p precision : Nat) (a b : Int) (count : Nat) (after : Cells)
    (returned : (rows csharp p precision a b count).value=some after) : after 0=0 := by
  induction count generalizing after with
  | zero => rw [rows] at returned; exact prepare_zero csharp p precision a b after returned
  | succ count ih =>
    rw [rows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    obtain ⟨answer,_,rfl⟩ := returned_step_witness csharp p (count+3) before after later
    simpa only [Function.update_of_ne (by omega : 0≠count+3)] using ih before earlier

theorem returned_zero (csharp : Bool) (p precision : Nat) (a b : Int) (after : Cells)
    (returned : (compute csharp p precision a b).value=some after) : after 0=0 :=
  rows_zero csharp p precision a b (precision-2) after returned

theorem prepare_future_zero (csharp : Bool) (p precision : Nat) (a b : Int) (after : Cells)
    (returned : (prepare csharp p precision a b).value=some after) (i : Nat) (future : precision < i) : after i=0 := by
  obtain ⟨before,first,second⟩ := prepare_witness csharp p precision a b after returned
  exact (guarded_seed_future csharp p precision 2 7 b before after second i future).trans
    (guarded_seed_future csharp p precision 1 5 a initial before first i future)

theorem rows_future_zero (csharp : Bool) (p precision : Nat) (a b : Int) (count : Nat) (fits : count ≤ precision-2)
    (after : Cells) (returned : (rows csharp p precision a b count).value=some after) (i : Nat) (future : precision < i) : after i=0 := by
  induction count generalizing after with
  | zero => rw [rows] at returned; exact prepare_future_zero csharp p precision a b after returned i future
  | succ count ih =>
    rw [rows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    obtain ⟨answer,_,rfl⟩ := returned_step_witness csharp p (count+3) before after later
    simpa only [Function.update_of_ne (by omega : i≠count+3)] using ih (by omega) before earlier

def values (precision : Nat) (cells : Cells) : List Int := List.ofFn (fun k : Fin (precision+1) => cells k.val)

theorem values_length (precision : Nat) (cells : Cells) : (values precision cells).length=precision+1 := List.length_ofFn

theorem values_coefficient (precision : Nat) (cells : Cells) (k : Nat) (within : k ≤ precision) :
    (values precision cells).getD k 0=cells k := by
  rw [List.getD_eq_getElem _ _ (by rw [values_length]; omega)]
  exact List.getElem_ofFn _

end Cryptopals.SEACoefficientDirectStructure
