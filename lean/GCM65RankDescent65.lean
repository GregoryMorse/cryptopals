import Std

set_option autoImplicit false

/-! The highest-set-bit elimination used by both hosts' `Independent`
routine is a strict descent. This is the missing termination/cost invariant
for a source-shaped rank-check loop. -/
namespace Cryptopals.GCM65RankDescent65

theorem xor_same_log2_lt (left right : Nat)
    (leftNonzero : left ≠ 0) (rightNonzero : right ≠ 0)
    (same : left.log2 = right.log2) :
    left ^^^ right < 2 ^ left.log2 := by
  let power := 2 ^ left.log2
  have positive : 0 < power := Nat.two_pow_pos _
  have leftLow : power ≤ left := Nat.log2_self_le leftNonzero
  have leftHigh : left < 2 * power := by
    simpa [power, Nat.pow_succ, Nat.mul_comm] using
      (Nat.lt_log2_self (n := left))
  have rightLow : power ≤ right := by
    have bound := Nat.log2_self_le rightNonzero
    rw [← same] at bound
    exact bound
  have rightHigh : right < 2 * power := by
    have bound := (Nat.lt_log2_self (n := right))
    rw [← same] at bound
    simpa [power, Nat.pow_succ, Nat.mul_comm] using bound
  have leftQuotient : left / power = 1 :=
    Nat.div_eq_of_lt_le (by omega) (by omega)
  have rightQuotient : right / power = 1 :=
    Nat.div_eq_of_lt_le (by omega) (by omega)
  have xorQuotient : (left ^^^ right) / power = 0 := by
    rw [show power = 2 ^ left.log2 by rfl, Nat.xor_div_two_pow,
      leftQuotient, rightQuotient]
    decide
  exact (Nat.div_eq_zero_iff_lt positive).mp xorQuotient

theorem xor_same_log2_decreases (left right : Nat)
    (leftNonzero : left ≠ 0) (rightNonzero : right ≠ 0)
    (same : left.log2 = right.log2) :
    left ^^^ right < left := by
  have below := xor_same_log2_lt left right leftNonzero rightNonzero same
  have leading := Nat.log2_self_le leftNonzero
  omega

/-- A source-shaped single-row reduction: a missing pivot inserts the row;
an occupied pivot XORs its basis row and repeats. The returned second field
counts while-loop visits, including the terminal insertion visit. -/
def reduceRow (basis : Nat → Nat)
    (valid : ∀ pivot, basis pivot ≠ 0 → (basis pivot).log2 = pivot)
    (row : Nat) : Nat × Nat :=
  if zero : row = 0 then (0, 0)
  else
    let pivot := row.log2
    let existing := basis pivot
    if missing : existing = 0 then (row, 1)
    else
      let later := reduceRow basis valid (row ^^^ existing)
      (later.1, later.2 + 1)
termination_by row
decreasing_by
  exact xor_same_log2_decreases row existing zero missing (valid pivot missing).symm

theorem reduce_row_visit_bound (basis : Nat → Nat)
    (valid : ∀ pivot, basis pivot ≠ 0 → (basis pivot).log2 = pivot)
    (row : Nat) :
    (reduceRow basis valid row).2 ≤ row.log2 + (if row = 0 then 0 else 1) := by
  induction row using Nat.strongRecOn with
  | ind row ih =>
      by_cases zero : row = 0
      · subst row
        simp [reduceRow]
      · have shape : (reduceRow basis valid row).2 =
            (if basis row.log2 = 0 then 1 else
              (reduceRow basis valid (row ^^^ basis row.log2)).2 + 1) := by
          rw [reduceRow]
          simp only [zero, dite_false]
          split <;> rfl
        rw [shape]
        simp only [zero, ite_false]
        by_cases missing : basis row.log2 = 0
        · simp only [missing, ite_true]
          omega
        · simp only [missing, ite_false]
          have same : row.log2 = (basis row.log2).log2 :=
            (valid row.log2 missing).symm
          have decrease : row ^^^ basis row.log2 < row :=
            xor_same_log2_decreases row (basis row.log2) zero missing same
          have below : row ^^^ basis row.log2 < 2 ^ row.log2 :=
            xor_same_log2_lt row (basis row.log2) zero missing same
          have later := ih (row ^^^ basis row.log2) decrease
          by_cases nextZero : row ^^^ basis row.log2 = 0
          · rw [nextZero]
            simp [reduceRow]
          · have logDecrease : (row ^^^ basis row.log2).log2 < row.log2 :=
              (Nat.log2_lt nextZero).mpr below
            have laterBound :
                (reduceRow basis valid (row ^^^ basis row.log2)).2 ≤
                  (row ^^^ basis row.log2).log2 + 1 := by
              simpa only [nextZero, ite_false] using later
            omega

/-- The source row-reduction loop visits at most one pivot per input bit.
The bound includes the final insertion visit when the row survives. -/
theorem reduce_row_128_visit_cap (basis : Nat → Nat)
    (valid : ∀ pivot, basis pivot ≠ 0 → (basis pivot).log2 = pivot)
    (row : Nat) (bounded : row < 2 ^ 128) :
    (reduceRow basis valid row).2 ≤ 128 := by
  have visits := reduce_row_visit_bound basis valid row
  by_cases zero : row = 0
  · subst row
    simp [reduceRow]
  · have logBound : row.log2 < 128 := (Nat.log2_lt zero).mpr bounded
    simp only [zero, ite_false] at visits
    omega

theorem reduce_row_terminal (basis : Nat → Nat)
    (valid : ∀ pivot, basis pivot ≠ 0 → (basis pivot).log2 = pivot)
    (row : Nat) :
    (reduceRow basis valid row).1 = 0 ∨
      basis (reduceRow basis valid row).1.log2 = 0 := by
  induction row using Nat.strongRecOn with
  | ind row ih =>
      by_cases zero : row = 0
      · subst row
        simp [reduceRow]
      · by_cases missing : basis row.log2 = 0
        · right
          simp [reduceRow, zero, missing]
        · have same : row.log2 = (basis row.log2).log2 :=
            (valid row.log2 missing).symm
          have decrease : row ^^^ basis row.log2 < row :=
            xor_same_log2_decreases row (basis row.log2) zero missing same
          rw [reduceRow]
          simp only [zero, dite_false, missing]
          exact ih (row ^^^ basis row.log2) decrease

theorem reduce_row_output_le (basis : Nat → Nat)
    (valid : ∀ pivot, basis pivot ≠ 0 → (basis pivot).log2 = pivot)
    (row : Nat) : (reduceRow basis valid row).1 ≤ row := by
  induction row using Nat.strongRecOn with
  | ind row ih =>
      by_cases zero : row = 0
      · subst row
        simp [reduceRow]
      · by_cases missing : basis row.log2 = 0
        · simp [reduceRow, zero, missing]
        · have same : row.log2 = (basis row.log2).log2 :=
            (valid row.log2 missing).symm
          have decrease : row ^^^ basis row.log2 < row :=
            xor_same_log2_decreases row (basis row.log2) zero missing same
          have later := ih (row ^^^ basis row.log2) decrease
          rw [reduceRow]
          simp only [zero, dite_false, missing]
          omega

/-- Mutable rank basis with the invariant used by both host implementations. -/
structure Basis where
  get : Nat → Nat
  valid : ∀ pivot, get pivot ≠ 0 → (get pivot).log2 = pivot

def Basis.insert (basis : Basis) (row : Nat)
    (_missing : basis.get row.log2 = 0) : Basis where
  get := fun pivot => if pivot = row.log2 then row else basis.get pivot
  valid := by
    intro pivot nonzero
    by_cases same : pivot = row.log2
    · simp [same]
    · simpa [same] using basis.valid pivot (by simpa [same] using nonzero)

def Basis.step (basis : Basis) (row : Nat) : Basis × Nat :=
  let reduced := reduceRow basis.get basis.valid row
  if zero : reduced.1 = 0 then (basis, reduced.2)
  else
    (basis.insert reduced.1
      ((reduce_row_terminal basis.get basis.valid row).resolve_left zero), reduced.2)

def rankCheck (basis : Basis) : List Nat → Basis × Nat
  | [] => (basis, 0)
  | row :: tail =>
      let current := basis.step row
      let later := rankCheck current.1 tail
      (later.1, current.2 + later.2)

/-- One complete independent-row pass, including every changing-basis pivot
visit, is bounded by 128 visits per source row. -/
theorem rank_check_128_visit_cap (basis : Basis) (rows : List Nat)
    (bounded : ∀ row ∈ rows, row < 2 ^ 128) :
    (rankCheck basis rows).2 ≤ 128 * rows.length := by
  induction rows generalizing basis with
  | nil => simp [rankCheck]
  | cons row tail ih =>
      have headBound : row < 2 ^ 128 := bounded row (by simp)
      have tailBound : ∀ item ∈ tail, item < 2 ^ 128 := by
        intro item member
        exact bounded item (by simp [member])
      have headVisits : (basis.step row).2 ≤ 128 := by
        by_cases zero : (reduceRow basis.get basis.valid row).1 = 0
        · simp only [Basis.step, zero, dite_true]
          exact reduce_row_128_visit_cap basis.get basis.valid row headBound
        · simp only [Basis.step, zero, dite_false]
          exact reduce_row_128_visit_cap basis.get basis.valid row headBound
      have tailVisits := ih (basis.step row).1 tailBound
      simp only [rankCheck, List.length_cons]
      omega

def emptyBasis : Basis where
  get := fun _ => 0
  valid := by simp

def batchVisits (checks : List (List Nat)) : Nat :=
  (checks.map (fun rows => (rankCheck emptyBasis rows).2)).sum

theorem batch_visits_le_rows (checks : List (List Nat))
    (bounded : ∀ rows ∈ checks, ∀ row ∈ rows, row < 2 ^ 128) :
    batchVisits checks ≤ 128 * (checks.map List.length).sum := by
  induction checks with
  | nil => simp [batchVisits]
  | cons rows tail ih =>
      have headBound : ∀ row ∈ rows, row < 2 ^ 128 :=
        bounded rows (by simp)
      have tailBound : ∀ other ∈ tail, ∀ row ∈ other,
          row < 2 ^ 128 := by
        intro other member row rowMember
        exact bounded other (by simp [member]) row rowMember
      have head := rank_check_128_visit_cap emptyBasis rows headBound
      have rest := ih tailBound
      simp only [batchVisits, List.map_cons, List.sum_cons] at *
      omega

theorem total_rows_cap (checks : List (List Nat))
    (rowCount : ∀ rows ∈ checks, rows.length ≤ 256) :
    (checks.map List.length).sum ≤ 256 * checks.length := by
  induction checks with
  | nil => simp
  | cons rows tail ih =>
      have head := rowCount rows (by simp)
      have tailBound : ∀ other ∈ tail, other.length ≤ 256 := by
        intro other member
        exact rowCount other (by simp [member])
      have rest := ih tailBound
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      omega

/-- The accepted-query rank callbacks cost at most 128 pivot visits for each
of at most 256 input rows. The query budget is the existing source controller
bound; this theorem exposes the complete aggregate pivot count. -/
theorem batch_visits_query_cap (checks : List (List Nat))
    (bounded : ∀ rows ∈ checks, ∀ row ∈ rows, row < 2 ^ 128)
    (rowCount : ∀ rows ∈ checks, rows.length ≤ 256)
    (queryCount : checks.length ≤ 16646020) :
    batchVisits checks ≤ 545456783360 := by
  have rowTotal := total_rows_cap checks rowCount
  have visits := batch_visits_le_rows checks bounded
  omega

end Cryptopals.GCM65RankDescent65
