import LllFinitePrefixSums62

set_option autoImplicit false

/-! Connect the actual finite Gram--Schmidt tables to the global reducer
state. The table is copied, not recomputed from a specification; only its
used coefficient cells are read. -/
namespace Cryptopals.LllStateInitialization62

open LllGramSchmidtUpdates62 LllReductionState62 LllFinitePrefixSums62

@[irreducible] def sourceRows {m n : Nat} (basis : Fin m → Fin n → Int) : List (Vector n) :=
  List.ofFn (fun row : Fin m => rationalize (basis row))

def sourceData {m n : Nat} (basis : Fin m → Fin n → Int) : LllGramSchmidtState62.State n :=
  LllGramSchmidtState62.run (sourceRows basis)

def initialState {m n : Nat} (basis : Fin m → Fin n → Int) : State m n :=
  { basis := basis
    orthogonal := fun row => (sourceData basis).orthogonal[row.val]!
    mu := fun row column => ((sourceData basis).coefficients[row.val]!)[column.val]!
    norms := fun row => (sourceData basis).norms[row.val]! }

theorem source_length {m n : Nat} (basis : Fin m → Fin n → Int) :
    (sourceRows basis).length = m := by simp only [sourceRows, List.length_ofFn]

theorem source_row {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) :
    (sourceRows basis)[row.val]! = rationalize (basis row) := by
  have bound : row.val < (sourceRows basis).length := by rw [source_length]; exact row.isLt
  have looked := List.getElem_ofFn (f := fun i : Fin m => rationalize (basis i))
    (i := row.val) (by rw [List.length_ofFn]; exact row.isLt)
  have equality : (sourceRows basis)[row.val]'bound = rationalize (basis row) := by
    simpa only [sourceRows] using looked
  simpa only [getElem!_pos, bound] using equality

theorem source_independent {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LinearIndependent Rat (fun row : Fin (sourceRows basis).length => (sourceRows basis)[row]) := by
  let embed : Fin (sourceRows basis).length → Fin m := fun row =>
    ⟨row.val, lt_of_lt_of_eq row.isLt (source_length basis)⟩
  have injective : Function.Injective embed := by
    intro a b same
    exact Fin.ext (congrArg (fun row : Fin m => row.val) same)
  have family : (fun row : Fin (sourceRows basis).length => (sourceRows basis)[row]) =
      (fun row => rationalize (basis (embed row))) := by
    funext row
    simp only [Fin.getElem_fin, sourceRows, List.getElem_ofFn, embed]
  rw [family]
  exact independent.comp embed injective

theorem source_orthogonal_length {m n : Nat} (basis : Fin m → Fin n → Int) :
    (sourceData basis).orthogonal.length = m := by
  rw [sourceData, LllGramSchmidtState62.run_orthogonal,
    LllGramSchmidtConstruction62.gram_length, source_length]

theorem source_norm_length {m n : Nat} (basis : Fin m → Fin n → Int) :
    (sourceData basis).norms.length = m := by
  rw [sourceData, LllGramSchmidtState62.run_norms, List.length_map,
    LllGramSchmidtConstruction62.gram_length, source_length]

theorem source_coefficient_length {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) :
    ((sourceData basis).coefficients[row.val]!).length = row.val := by
  have inputBound : row.val < (sourceRows basis).length := by rw [source_length]; exact row.isLt
  have bound : row.val < (sourceData basis).coefficients.length := by
    rw [sourceData, LllGramSchmidtState62.coefficient_row_count, source_length]
    exact row.isLt
  simp only [getElem!_pos, bound]
  exact LllGramSchmidtState62.coefficient_column_count (sourceRows basis) row.val inputBound

theorem initialized_orthogonal_list {m n : Nat} (basis : Fin m → Fin n → Int) :
    List.ofFn (initialState basis).orthogonal = (sourceData basis).orthogonal := by
  exact ofFn_lookup _ (source_orthogonal_length basis)

theorem initialized_reconstruction {m n : Nat} (basis : Fin m → Fin n → Int) (row : Fin m) :
    rationalize (basis row) =
      combination (triangular (initialState basis).mu row) (initialState basis).orthogonal := by
  have inputBound : row.val < (sourceRows basis).length := by rw [source_length]; exact row.isLt
  have orthoBound : row.val < (sourceData basis).orthogonal.length := by
    rw [source_orthogonal_length]; exact row.isLt
  have muBound : row.val < (sourceData basis).coefficients.length := by
    rw [sourceData, LllGramSchmidtState62.coefficient_row_count, source_length]
    exact row.isLt
  have inputValue : (sourceRows basis)[row.val]'inputBound = rationalize (basis row) := by
    simpa only [getElem!_pos, inputBound] using source_row basis row
  have old := LllGramSchmidtState62.run_row_reconstruction (sourceRows basis) row.val inputBound
  rw [inputValue] at old
  have reconstructed : (sourceData basis).orthogonal[row.val]! +
      List.sum (List.map (fun pair : Vector n × Rat => pair.2 • pair.1)
        (List.zip ((sourceData basis).orthogonal.take row.val)
          ((sourceData basis).coefficients[row.val]!))) = rationalize (basis row) := by
    simp only [getElem!_pos, orthoBound, muBound]
    exact old
  rw [zip_prefix_weights _ _ _ (source_orthogonal_length basis)
    (source_coefficient_length basis row) (Nat.le_of_lt row.isLt)] at reconstructed
  rw [triangular_combination]
  exact reconstructed.symm

theorem initialized_valid {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    Valid (initialState basis) := by
  have originalIndependent := source_independent basis independent
  have outputOrthogonal : LllOrthogonalProjection62.Orthogonal (sourceData basis).orthogonal := by
    rw [sourceData, LllGramSchmidtState62.run_orthogonal]
    exact (LllGramSchmidtConstruction62.gram_orthogonal_positive _ originalIndependent).1
  have outputPositive : ∀ value ∈ (sourceData basis).norms, 0 < value :=
    LllGramSchmidtState62.run_norms_positive (sourceRows basis) originalIndependent
  have coherent : (sourceData basis).norms = (sourceData basis).orthogonal.map norm := by
    rw [sourceData, LllGramSchmidtState62.run_norms, LllGramSchmidtState62.run_orthogonal]
  refine ⟨?_, ?_, ?_, initialized_reconstruction basis⟩
  · intro i j different
    have hi : i.val < (sourceData basis).orthogonal.length := by
      rw [source_orthogonal_length]; exact i.isLt
    have hj : j.val < (sourceData basis).orthogonal.length := by
      rw [source_orthogonal_length]; exact j.isLt
    by_cases before : i < j
    · simpa only [initialState, getElem!_pos, hi, hj] using
        outputOrthogonal.rel_getElem_of_lt hi hj before
    · have reverse : j < i := by omega
      change (sourceData basis).orthogonal[i.val]! ⬝ᵥ (sourceData basis).orthogonal[j.val]! = 0
      rw [dotProduct_comm]
      simpa only [getElem!_pos, hi, hj] using outputOrthogonal.rel_getElem_of_lt hj hi reverse
  · intro i
    have hi : i.val < (sourceData basis).norms.length := by rw [source_norm_length]; exact i.isLt
    simpa only [initialState, getElem!_pos, hi] using
      outputPositive ((sourceData basis).norms[i.val]'hi) (List.getElem_mem hi)
  · intro i
    have ho : i.val < (sourceData basis).orthogonal.length := by
      rw [source_orthogonal_length]; exact i.isLt
    have hn : i.val < (sourceData basis).norms.length := by rw [source_norm_length]; exact i.isLt
    have sampled := congrArg (fun values : List Rat => values[i.val]?) coherent
    rw [List.getElem?_eq_getElem hn, List.getElem?_map, List.getElem?_eq_getElem ho] at sampled
    simpa only [initialState, getElem!_pos, ho, hn] using Option.some.inj sampled

theorem initialization_guard_returns {m n : Nat} (basis : Fin m → Fin n → Int)
    (nonempty : 0 < m) (independent : LinearIndependent Rat (fun row => rationalize (basis row))) :
    LllGramSchmidtGuard62.checkedRun (sourceRows basis) = some (sourceData basis) := by
  have rowsNonempty : sourceRows basis ≠ [] := by
    intro zero
    have length := source_length basis
    rw [zero, List.length_nil] at length
    omega
  exact LllGramSchmidtGuard62.checked_run_complete _ rowsNonempty (source_independent basis independent)

end Cryptopals.LllStateInitialization62
