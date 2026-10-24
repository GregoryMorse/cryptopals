import ConcreteLll62FullRank
import LllGramSchmidtGuard62

set_option autoImplicit false

/-! Guarded Gram--Schmidt initialization of the actual 22-dimensional
host matrix. All conclusions come from the finite source program and
the structural rank theorem; no precomputed orthogonal rows are supplied. -/
namespace Cryptopals.ConcreteLll62GramSchmidt

open LllGramSchmidtUpdates62 LllProjectionLoop62 LllOrthogonalProjection62
open LllGramSchmidtConstruction62 LllGramSchmidtState62 LllGramSchmidtGuard62

@[irreducible] def inputRows : List (Vector 22) :=
  List.ofFn (fun row : Fin 22 => ConcreteLll62FullRank.basis row)

def initialized : State 22 := run inputRows

theorem input_length : inputRows.length = 22 := by simp [inputRows]

theorem input_cell (row column : Fin 22) :
    (inputRows[row.val]!) column = (ConcreteLll62SourceBridge.hostCell row column : Rat) := by
  have bound : row.val < inputRows.length := by rw [input_length]; exact row.isLt
  have looked := List.getElem_ofFn (f := fun i : Fin 22 => ConcreteLll62FullRank.basis i)
    (i := row.val) (by rw [List.length_ofFn]; exact row.isLt)
  have equality : inputRows[row.val]'bound = ConcreteLll62FullRank.basis row := by
    simpa only [inputRows] using looked
  simpa only [getElem!_pos, bound, ConcreteLll62FullRank.basis] using
    congrArg (fun vector : Vector 22 => vector column) equality

theorem input_independent :
    LinearIndependent Rat (fun row : Fin inputRows.length => inputRows[row]) := by
  let embed : Fin inputRows.length → Fin 22 := fun row =>
    ⟨row.val, lt_of_lt_of_eq row.isLt input_length⟩
  have injective : Function.Injective embed := by
    intro a b same
    exact Fin.ext (congrArg (fun row : Fin 22 => row.val) same)
  have mapped := ConcreteLll62FullRank.rows_linearly_independent.comp embed injective
  have family : (fun row : Fin inputRows.length => inputRows[row]) =
      (fun row => ConcreteLll62FullRank.basis (embed row)) := by
    funext row
    simp only [Fin.getElem_fin, inputRows, List.getElem_ofFn, embed]
  rw [family]
  exact mapped

theorem initialization_returns : checkedRun inputRows = some initialized := by
  exact checked_run_complete inputRows (by simp [inputRows]) input_independent

theorem initial_shape_and_norms :
    initialized.orthogonal.length = 22 ∧
      initialized.coefficients.map List.length = List.range 22 ∧
      initialized.norms = initialized.orthogonal.map norm := by
  refine ⟨?_, ?_, ?_⟩
  · rw [initialized, run_orthogonal, gram_length, input_length]
  · rw [initialized, run_lengths, input_length]
  · rw [initialized, run_norms, run_orthogonal]

theorem initial_orthogonal_positive :
    Orthogonal initialized.orthogonal ∧ ∀ value ∈ initialized.norms, 0 < value := by
  refine ⟨?_, run_norms_positive inputRows input_independent⟩
  rw [initialized, run_orthogonal]
  exact (gram_orthogonal_positive inputRows input_independent).1

theorem initial_used_coefficients (row column : Nat) (hr : row < inputRows.length)
    (hc : column < row) :
    (initialized.coefficients[row]'(by
      simpa only [initialized, coefficient_row_count] using hr))[column]'
        (by simpa only [initialized, coefficient_column_count inputRows row hr] using hc) =
      coefficient inputRows[row] (initialized.orthogonal[column]'(by
        simp only [initialized, run_orthogonal, gram_length]; omega)) := by
  simpa only [initialized, run_orthogonal] using
    used_coefficient_value inputRows row column hr hc

theorem initial_row_reconstruction (row : Nat) (hr : row < inputRows.length) :
    initialized.orthogonal[row]'(by
      rw [initialized, run_orthogonal, gram_length]; exact hr) +
      List.sum (List.map (fun pair : Vector 22 × Rat => pair.2 • pair.1)
        (List.zip (initialized.orthogonal.take row)
          (initialized.coefficients[row]'(by
            rw [initialized, coefficient_row_count]; exact hr)))) = inputRows[row] := by
  exact run_row_reconstruction inputRows row hr

theorem initial_span : spanRows initialized.orthogonal = spanRows inputRows := by
  rw [initialized, run_orthogonal, gram_span]

end Cryptopals.ConcreteLll62GramSchmidt
