import SEAKernelSeriesCompletion

set_option autoImplicit false
set_option Elab.async false

/-! Visits in the actually evaluated exponential stream. A row's weighted
sum precedes its inverse, so the first rejecting row is included. Later
failed-prefix dispatches evaluate no additional sum. The observer below
reads the cached-prefix branch; it does not add work to the source program. -/
namespace Cryptopals.SEAKernelSeriesVisits

open SEAKernelSeriesPrograms

structure Visits where
  rows : Nat
  terms : Nat
  deriving DecidableEq

def plannedTerms (count : Nat) : Nat := ∑ i ∈ Finset.range count, (i+1)

def evaluated (csharp : Bool) (p degree : Nat) (logarithm : Cells) : Nat → Visits
  | 0 => ⟨0,0⟩
  | count+1 =>
      let before := evaluated csharp p degree logarithm count
      match (expRows csharp p degree logarithm count).value with
      | none => before
      | some _ => ⟨before.rows+1,before.terms+(count+1)⟩

def multiplications (csharp : Bool) (p degree : Nat) (logarithm : Cells) (count : Nat) : Nat :=
  2*(evaluated csharp p degree logarithm count).terms

theorem planned_terms_succ (count : Nat) : plannedTerms (count+1)=plannedTerms count+(count+1) := by
  simp only [plannedTerms,Finset.sum_range_succ]

theorem planned_terms_exact (count : Nat) : 2*plannedTerms count=count*(count+1) := by
  induction count with
  | zero => simp [plannedTerms]
  | succ count ih => rw [planned_terms_succ]; nlinarith

theorem evaluated_bounds (csharp : Bool) (p degree : Nat) (logarithm : Cells) (count : Nat) :
    (evaluated csharp p degree logarithm count).rows ≤ count ∧
      (evaluated csharp p degree logarithm count).terms ≤ plannedTerms count := by
  induction count with
  | zero => simp [evaluated,plannedTerms]
  | succ count ih =>
    rw [evaluated]
    cases found : (expRows csharp p degree logarithm count).value with
    | none => dsimp only; rw [planned_terms_succ]; exact ⟨by omega,by omega⟩
    | some _ => dsimp only; rw [planned_terms_succ]; exact ⟨by omega,by omega⟩

theorem failed_prefix_adds_no_visits (csharp : Bool) (p degree : Nat) (logarithm : Cells) (count : Nat)
    (failed : (expRows csharp p degree logarithm count).value=none) :
    evaluated csharp p degree logarithm (count+1)=evaluated csharp p degree logarithm count := by
  simp only [evaluated,failed]

theorem reached_row_adds_all_terms (csharp : Bool) (p degree : Nat) (logarithm : Cells) (count : Nat) (before : Cells)
    (reached : (expRows csharp p degree logarithm count).value=some before) :
    (evaluated csharp p degree logarithm (count+1)).terms=
      (evaluated csharp p degree logarithm count).terms+(count+1) := by
  simp only [evaluated,reached]

theorem returned_exact (csharp : Bool) (p degree : Nat) (logarithm : Cells) (count : Nat) (after : Cells)
    (returned : (expRows csharp p degree logarithm count).value=some after) :
    evaluated csharp p degree logarithm count=⟨count,plannedTerms count⟩ := by
  induction count generalizing after with
  | zero => simp [evaluated,plannedTerms]
  | succ count ih =>
    rw [expRows] at returned
    obtain ⟨before,earlier,_⟩ := SEAWorkResult.returned_bind _ _ after returned
    simp only [evaluated,earlier,ih before earlier,planned_terms_succ]

theorem complete_visits (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)] (logarithm : Cells)
    (bound : degree<p) : evaluated csharp p degree logarithm degree=⟨degree,plannedTerms degree⟩ := by
  obtain ⟨after,returned⟩ := (SEAKernelSeriesCompletion.exponential_return_iff_characteristic csharp p degree logarithm).mpr bound
  exact returned_exact csharp p degree logarithm degree after returned

theorem complete_multiplications (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)] (logarithm : Cells)
    (bound : degree<p) : multiplications csharp p degree logarithm degree=degree*(degree+1) := by
  unfold multiplications
  rw [complete_visits csharp p degree logarithm bound]
  exact planned_terms_exact degree

theorem unconditional_multiplication_bound (csharp : Bool) (p degree : Nat) (logarithm : Cells) (count : Nat) :
    multiplications csharp p degree logarithm count ≤ count*(count+1) := by
  have bound := (evaluated_bounds csharp p degree logarithm count).2
  unfold multiplications
  rw [← planned_terms_exact count]
  omega

end Cryptopals.SEAKernelSeriesVisits
