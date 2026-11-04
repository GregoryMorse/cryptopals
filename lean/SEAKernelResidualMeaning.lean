import SEAKernelResidualLoop

set_option autoImplicit false
set_option Elab.async false

/-! Exact field meaning of the in-place inner scan. Distinct write indices
show that each cell reads its original incoming residual, while every row
uses the same saved pivot. No recurrence is supplied as a hypothesis. -/
namespace Cryptopals.SEAKernelResidualMeaning

open SEAKernelSeriesPrograms SEAKernelResidualLoop

attribute [local irreducible] run SEAKernelResidualRow.compute

theorem run_field (csharp : Bool) (p degree shift : Nat) (positive : 0<p) (pivot : Int)
    (power : List Int) (before : Cells) (count : Nat) :
    ∀ i, ((run csharp p degree shift pivot power before count).cells i : ZMod p)=
      if shift ≤ i ∧ i<shift+count then
        (before i : ZMod p)-(pivot : ZMod p)*(power.getD (i-shift) 0 : ZMod p) else (before i : ZMod p) := by
  induction count with
  | zero =>
    intro i
    rw [run]
    rw [ite_eq_right (by omega : ¬(shift ≤ i ∧ i<shift+0))]
  | succ count ih =>
    intro i
    rw [run]
    dsimp only
    by_cases here : i=shift+count
    · subst i
      rw [Function.update_self,SEAKernelResidualRow.result_field csharp p positive,
        next_cell_unmodified csharp p degree shift pivot power before count,
        ite_eq_left (by omega : shift ≤ shift+count ∧ shift+count<shift+(count+1))]
      have address : shift+count-shift=count := by omega
      rw [address]
    · rw [Function.update_of_ne here,ih i]
      have interval : (shift ≤ i ∧ i<shift+count) ↔ (shift ≤ i ∧ i<shift+(count+1)) := by omega
      simp only [interval]

theorem complete_field (csharp : Bool) (p degree shift : Nat) (positive : 0<p) (properShift : shift ≤ degree)
    (pivot : Int) (power : List Int) (before : Cells) (i : Nat) (within : i ≤ degree) :
    ((run csharp p degree shift pivot power before (width degree shift)).cells i : ZMod p)=
      if shift ≤ i then (before i : ZMod p)-(pivot : ZMod p)*(power.getD (i-shift) 0 : ZMod p) else (before i : ZMod p) := by
  rw [run_field csharp p degree shift positive pivot power before (width degree shift) i]
  by_cases lower : shift ≤ i
  · have upper : i<shift+width degree shift := by unfold width; omega
    rw [ite_eq_left ⟨lower,upper⟩,ite_eq_left lower]
  · rw [ite_eq_right (by omega : ¬(shift ≤ i ∧ i<shift+width degree shift)),ite_eq_right lower]

end Cryptopals.SEAKernelResidualMeaning
