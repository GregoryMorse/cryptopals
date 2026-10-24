import LllReductionState62
import Mathlib.Algebra.BigOperators.Fin

set_option autoImplicit false

/-! Relate the literal used-prefix list tables to finite triangular sums.
These lemmas avoid reading or constraining any unused coefficient cell. -/
namespace Cryptopals.LllFinitePrefixSums62

open LllGramSchmidtUpdates62 LllReductionState62

theorem ofFn_lookup {A : Type*} [Inhabited A] {m : Nat} (values : List A)
    (length : values.length = m) :
    List.ofFn (fun i : Fin m => values[i.val]!) = values := by
  apply List.ext_getElem (by simp only [List.length_ofFn, length])
  intro index hi hx
  rw [List.getElem_ofFn]
  simp only [getElem!_pos, hx]

theorem take_sum_ofFn {A : Type*} [AddCommMonoid A] {m : Nat} (values : Fin m → A)
    (count : Nat) (bound : count ≤ m) :
    ((List.ofFn values).take count).sum = ∑ i : Fin m, if i.val < count then values i else 0 := by
  induction m generalizing count with
  | zero =>
    have zero : count = 0 := by omega
    subst count
    simp
  | succ m ih =>
    cases count with
    | zero => simp
    | succ count =>
      rw [List.ofFn_succ, List.take_succ_cons, List.sum_cons,
        ih (fun i => values i.succ) count (by omega), Fin.sum_univ_succ]
      simp only [Fin.val_zero, Nat.zero_lt_succ, ite_true, Fin.val_succ,
        Nat.succ_lt_succ_iff]

theorem zip_prefix_weights {m n : Nat} (vectors : List (Vector n)) (weights : List Rat)
    (count : Nat) (vl : vectors.length = m) (wl : weights.length = count) (bound : count ≤ m) :
    ((vectors.take count).zip weights).map (fun pair => pair.2 • pair.1) =
      (List.ofFn (fun i : Fin m => weights[i.val]! • vectors[i.val]!)).take count := by
  apply List.ext_getElem
  · simp [List.length_take, vl, wl, Nat.min_eq_left bound]
  · intro index hi hx
    have smaller : index < count := by
      simpa only [List.length_map, List.length_zip, List.length_take, vl, wl,
        Nat.min_eq_left bound, Nat.min_self] using hi
    have hv : index < vectors.length := by omega
    have hw : index < weights.length := by omega
    simp only [List.getElem_map, List.getElem_zip, List.getElem_take,
      List.getElem_ofFn, getElem!_pos, hv, hw]

theorem triangular_combination {m n : Nat} (mu : Fin m → Fin m → Rat)
    (vectors : Fin m → Vector n) (row : Fin m) :
    combination (triangular mu row) vectors = vectors row +
      ((List.ofFn (fun column : Fin m => mu row column • vectors column)).take row.val).sum := by
  have term (column : Fin m) : triangular mu row column • vectors column =
      (if column.val < row.val then mu row column • vectors column else 0) +
      (if column = row then vectors column else 0) := by
    by_cases below : column < row
    · have different : column ≠ row := ne_of_lt below
      simp [triangular, below, different]
    · by_cases same : column = row
      · subst column
        simp [triangular]
      · simp [triangular, below, same]
  rw [take_sum_ofFn _ _ (Nat.le_of_lt row.isLt)]
  unfold combination
  simp_rw [term]
  simp only [Finset.sum_add_distrib, Finset.sum_ite_eq', Finset.mem_univ, ite_true]
  exact add_comm _ _

end Cryptopals.LllFinitePrefixSums62
