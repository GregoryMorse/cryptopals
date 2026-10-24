import LllOrthogonalProjection62
import Mathlib.LinearAlgebra.LinearIndependent.Basic

set_option autoImplicit false

/-! The finite outer Gram--Schmidt construction used by both hosts.
It appends one projected original row, leaves earlier rows unchanged,
preserves every prefix span and has positive norms for independent input. -/
namespace Cryptopals.LllGramSchmidtConstruction62

open LllGramSchmidtUpdates62 LllProjectionLoop62 LllOrthogonalProjection62

def extend {n : Nat} (previous : List (Vector n)) (original : Vector n) : List (Vector n) :=
  previous ++ [projectLoop original previous original]

def gramSchmidt {n : Nat} (rows : List (Vector n)) : List (Vector n) :=
  rows.foldl extend []

def PrefixIndependent {n : Nat} (rows : List (Vector n)) : Prop :=
  ∀ (index : Nat) (_bound : index < rows.length), rows[index] ∉ spanRows (rows.take index)

theorem fold_length {n : Nat} (rows previous : List (Vector n)) :
    (rows.foldl extend previous).length = previous.length + rows.length := by
  induction rows generalizing previous with
  | nil => simp
  | cons v vs ih =>
    simp only [List.foldl_cons, ih, extend, List.length_append,
      List.length_cons, List.length_nil]
    omega

theorem gram_length {n : Nat} (rows : List (Vector n)) :
    (gramSchmidt rows).length = rows.length := by
  simpa only [gramSchmidt, List.length_nil, zero_add] using fold_length rows []

theorem fold_prefix {n : Nat} (rows previous : List (Vector n)) :
    ∃ remaining, rows.foldl extend previous = previous ++ remaining := by
  induction rows generalizing previous with
  | nil => exact ⟨[], by simp⟩
  | cons v vs ih =>
    obtain ⟨remaining, output⟩ := ih (extend previous v)
    refine ⟨projectLoop v previous v :: remaining, ?_⟩
    rw [List.foldl_cons, output]
    simp only [extend, List.append_assoc, List.singleton_append]

theorem gram_append {n : Nat} (rows : List (Vector n)) (v : Vector n) :
    gramSchmidt (rows ++ [v]) = extend (gramSchmidt rows) v := by
  simp only [gramSchmidt, List.foldl_append, List.foldl_cons, List.foldl_nil]

theorem gram_append_take {n : Nat} (rows remaining : List (Vector n)) :
    (gramSchmidt (rows ++ remaining)).take rows.length = gramSchmidt rows := by
  simp only [gramSchmidt, List.foldl_append]
  change (remaining.foldl extend (gramSchmidt rows)).take rows.length = gramSchmidt rows
  obtain ⟨tail, output⟩ := fold_prefix remaining (gramSchmidt rows)
  rw [output, ← gram_length rows, List.take_left]

theorem gram_take {n : Nat} (rows : List (Vector n)) (count : Nat) :
    (gramSchmidt rows).take count = gramSchmidt (rows.take count) := by
  by_cases bound : count ≤ rows.length
  · have result := gram_append_take (rows.take count) (rows.drop count)
    simpa only [List.take_append_drop, List.length_take, Nat.min_eq_left bound] using result
  · have bound' : rows.length ≤ count := by omega
    rw [List.take_of_length_le bound',
      List.take_of_length_le (by rw [gram_length]; exact bound')]

theorem fold_span {n : Nat} (rows previous : List (Vector n)) :
    spanRows (rows.foldl extend previous) = spanRows previous ⊔ spanRows rows := by
  induction rows generalizing previous with
  | nil => simp [spanRows]
  | cons v vs ih =>
    rw [List.foldl_cons, ih]
    change spanRows (previous ++ [projectLoop v previous v]) ⊔ spanRows vs = _
    rw [projection_span, span_rows_append]
    have consSpan : spanRows (v :: vs) = spanRows [v] ⊔ spanRows vs :=
      span_rows_append [v] vs
    rw [consSpan, sup_assoc]

theorem gram_span {n : Nat} (rows : List (Vector n)) :
    spanRows (gramSchmidt rows) = spanRows rows := by
  simpa [gramSchmidt, spanRows] using fold_span rows []

theorem independent_prefixes {n : Nat} (rows : List (Vector n))
    (independent : LinearIndependent Rat (fun i : Fin rows.length => rows[i])) :
    PrefixIndependent rows := by
  intro index bound member
  have inclusion : spanRows (rows.take index) ≤ Submodule.span Rat
      ((fun i : Fin rows.length => rows[i]) '' {i | i.val < index}) := by
    apply Submodule.span_mono
    intro v contained
    obtain ⟨i, hi, value⟩ := List.mem_take_iff_getElem.mp contained
    exact ⟨⟨i, (Nat.lt_min.mp hi).2⟩, (Nat.lt_min.mp hi).1, value⟩
  have absent := independent.notMem_span_image
    (s := {i : Fin rows.length | i.val < index}) (x := ⟨index, bound⟩) (by simp)
  exact absent (inclusion member)

theorem prefix_invariant {n : Nat} (rows : List (Vector n))
    (independent : PrefixIndependent rows) (count : Nat) (bound : count ≤ rows.length) :
    Orthogonal (gramSchmidt (rows.take count)) ∧
      ∀ u ∈ gramSchmidt (rows.take count), 0 < norm u := by
  induction count with
  | zero => simp [gramSchmidt, Orthogonal]
  | succ count ih =>
    have earlier : count < rows.length := by omega
    obtain ⟨orthogonal, positive⟩ := ih (by omega)
    have missing : rows[count] ∉ spanRows (gramSchmidt (rows.take count)) := by
      rw [gram_span]
      exact independent count earlier
    have projectedPositive := independent_residual_positive rows[count]
      (gramSchmidt (rows.take count)) missing
    rw [List.take_succ_eq_append_getElem earlier, gram_append]
    refine ⟨append_projected_orthogonal rows[count] _ orthogonal
      (fun u member => ne_of_gt (positive u member)), ?_⟩
    intro u member
    rcases List.mem_append.mp member with old | fresh
    · exact positive u old
    · have same : u = projectLoop rows[count] (gramSchmidt (rows.take count)) rows[count] :=
        by simpa using fresh
      rw [same]
      exact projectedPositive

theorem gram_orthogonal_positive {n : Nat} (rows : List (Vector n))
    (independent : LinearIndependent Rat (fun i : Fin rows.length => rows[i])) :
    Orthogonal (gramSchmidt rows) ∧ ∀ u ∈ gramSchmidt rows, 0 < norm u := by
  have result := prefix_invariant rows (independent_prefixes rows independent)
    rows.length le_rfl
  simpa only [List.take_length] using result

theorem gram_row_formula {n : Nat} (rows : List (Vector n))
    (index : Nat) (bound : index < rows.length) :
    (gramSchmidt rows)[index]'(by rw [gram_length]; exact bound) =
      projectLoop rows[index] (gramSchmidt (rows.take index)) rows[index] := by
  have prefixCount : (gramSchmidt (rows.take index)).length = index := by
    rw [gram_length, List.length_take, Nat.min_eq_left (Nat.le_of_lt bound)]
  have takenRows := gram_take rows (index + 1)
  rw [List.take_succ_eq_append_getElem bound, gram_append] at takenRows
  have freshLookup :
      (extend (gramSchmidt (rows.take index)) rows[index])[index]? =
        some (projectLoop rows[index] (gramSchmidt (rows.take index)) rows[index]) := by
    simpa only [extend, prefixCount] using
      (List.getElem?_concat_length (l := gramSchmidt (rows.take index))
        (a := projectLoop rows[index] (gramSchmidt (rows.take index)) rows[index]))
  have result := congrArg (fun values : List (Vector n) => values[index]?) takenRows
  rw [List.getElem?_take_of_succ, freshLookup,
    List.getElem?_eq_getElem (by rw [gram_length]; exact bound)] at result
  exact Option.some.inj result

end Cryptopals.LllGramSchmidtConstruction62
