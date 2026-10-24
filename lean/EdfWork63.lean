import EdfSource63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Finite first-match work and whole-tree gcd-test bounds for source EDF.
These are operation counts, not wall-clock or physical memory claims. -/
namespace Cryptopals.EdfWork63

open GF128WordPolynomial GF128WordDivision GF128WordTrace GF128WordEDF
open EdfProperGcd63 EdfSource63

def countedFirst {α : Type*} (test : α → Bool) : List α → Nat × Option α
  | [] => (0, none)
  | item :: rest =>
      if test item then (1, some item)
      else let tail := countedFirst test rest; (tail.1 + 1, tail.2)

theorem counted_first_refines {α : Type*} (test : α → Bool) (remaining : List α) :
    (countedFirst test remaining).2 = remaining.find? test := by
  induction remaining with
  | nil => rfl
  | cons item rest ih =>
    simp only [countedFirst, List.find?_cons]
    split <;> simp_all

theorem counted_first_bound {α : Type*} (test : α → Bool) (remaining : List α) :
    (countedFirst test remaining).1 ≤ remaining.length := by
  induction remaining with
  | nil => exact Nat.le_refl 0
  | cons item rest ih =>
    simp only [countedFirst, List.length_cons]
    split <;> simp_all

theorem scan_order_length (size : Nat) : (scanOrder size).length = 128 * (size - 1) := by
  have positiveLength (count : Nat) : ((List.range count).filter (0 < ·)).length = count - 1 := by
    induction count with
    | zero => rfl
    | succ count ih =>
      rw [List.range_succ, List.filter_append, List.length_append]
      by_cases zero : count = 0
      · subst count
        rfl
      · have positive : 0 < count := Nat.pos_of_ne_zero zero
        simp only [List.filter_cons, List.filter_nil, positive, decide_true, ite_true, List.length_singleton, ih]
        omega
  have flatLength (powers : List Nat) :
      (powers.flatMap fun power => (List.finRange 128).reverse.map fun bit => (power, bit)).length = 128 * powers.length := by
    induction powers with
    | nil => rfl
    | cons power rest ih =>
      simp only [List.flatMap_cons, List.length_append, List.length_map, List.length_reverse,
        List.length_finRange, ih, List.length_cons]
      omega
  rw [scanOrder, flatLength, positiveLength]

def fallbackTest (state : EDFBucket) (pair : Nat × Fin 128) : Bool :=
  decide (1 < (traceSplitWords state.value state.nonempty state.degree pair.1 pair.2).length ∧
    (traceSplitWords state.value state.nonempty state.degree pair.1 pair.2).length < state.value.length)

def countedFallback (state : EDFBucket) : Nat × Option (Nat × Fin 128) :=
  countedFirst (fallbackTest state) (scanOrder (size state))

theorem counted_fallback_refines (state : EDFBucket) :
    (countedFallback state).2 = firstProperTraceSplit state.value state.nonempty state.degree := by
  rw [countedFallback, counted_first_refines, firstProperTraceSplit, state.canonical]
  rfl

theorem fallback_work_bound (state : EDFBucket) :
    (countedFallback state).1 ≤ 128 * ((denote state.value).natDegree - 1) := by
  have bound := counted_first_bound (fallbackTest state) (scanOrder (size state))
  simpa only [countedFallback, scan_order_length, size_eq_degree] using bound

def selectionWork (state : EDFBucket) : Nat :=
  if size state = state.degree then 0
  else if state.degree = 1 then (EdfLinearScan63.countedScan state EdfLinearScan63.seeds).1
  else (EdfFastPrefix63.runPrefix state).gcds +
    if (EdfFastPrefix63.runPrefix state).selected.isSome then 0 else (countedFallback state).1

theorem selection_work_zero (state : EDFBucket) (exhausted : selectSeed state = none) : selectionWork state = 0 := by
  have base := (select_none_iff state).mp exhausted
  simp only [selectionWork, size_eq_degree, base, ite_true]

theorem selection_work_bound (state : EDFBucket) : selectionWork state ≤ 136 + 128 * (denote state.value).natDegree := by
  have linear := EdfLinearScan63.linear_scan_work state
  have prefixBound := (EdfFastPrefix63.prefix_work state).1
  have fallbackBound := fallback_work_bound state
  unfold selectionWork
  split
  · omega
  · split
    · omega
    · split <;> omega

def gcdWork (state : EDFBucket) : Nat :=
  match found : selectSeed state with
  | none => selectionWork state
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      selectionWork state + gcdWork children.left + gcdWork children.right
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem run_at_none (state : EDFBucket) (exhausted : selectSeed state = none) : run state = ⟨[state], 0⟩ := by
  rw [run]
  split
  · rfl
  · rename_i seed found
    rw [exhausted] at found
    cases found

theorem run_at_some (state : EDFBucket) (seed : List GF128Bit.Word) (found : selectSeed state = some seed) :
    run state = let children := construct state seed (select_sound state seed found)
      ⟨(run children.left).leaves ++ (run children.right).leaves,
        (run children.left).splits + (run children.right).splits + 1⟩ := by
  rw [run]
  split
  · rename_i exhausted
    rw [exhausted] at found
    cases found
  · rename_i other selected
    have same := Option.some.inj (selected.symm.trans found)
    subst other
    rfl

theorem gcd_work_at_none (state : EDFBucket) (exhausted : selectSeed state = none) : gcdWork state = 0 := by
  rw [gcdWork]
  split
  · exact selection_work_zero state exhausted
  · rename_i seed found
    rw [exhausted] at found
    cases found

theorem gcd_work_at_some (state : EDFBucket) (seed : List GF128Bit.Word) (found : selectSeed state = some seed) :
    gcdWork state = let children := construct state seed (select_sound state seed found)
      selectionWork state + gcdWork children.left + gcdWork children.right := by
  rw [gcdWork]
  split
  · rename_i exhausted
    rw [exhausted] at found
    cases found
  · rename_i other selected
    have same := Option.some.inj (selected.symm.trans found)
    subst other
    rfl

theorem gcd_work_tree_bound (state : EDFBucket) :
    gcdWork state ≤ (run state).splits * (136 + 128 * (denote state.value).natDegree) := by
  cases found : selectSeed state with
  | none =>
      rw [gcd_work_at_none state found, run_at_none state found]
      exact Nat.zero_le _
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      have left := gcd_work_tree_bound children.left
      have right := gcd_work_tree_bound children.right
      have localBound := selection_work_bound state
      have leftStrict := children.left_strict
      have rightStrict := children.right_strict
      have leftMonotone := Nat.mul_le_mul_left (run children.left).splits
        (show 136 + 128 * (denote children.left.value).natDegree ≤ 136 + 128 * (denote state.value).natDegree by omega)
      have rightMonotone := Nat.mul_le_mul_left (run children.right).splits
        (show 136 + 128 * (denote children.right.value).natDegree ≤ 136 + 128 * (denote state.value).natDegree by omega)
      rw [gcd_work_at_some state seed found, run_at_some state seed found]
      change selectionWork state + gcdWork children.left + gcdWork children.right ≤
        ((run children.left).splits + (run children.right).splits + 1) * (136 + 128 * (denote state.value).natDegree)
      nlinarith
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem gcd_work_degree_bound (state : EDFBucket) :
    gcdWork state ≤ ((denote state.value).natDegree - 1) * (136 + 128 * (denote state.value).natDegree) := by
  have splits := run_split_bound state
  exact (gcd_work_tree_bound state).trans
    (Nat.mul_le_mul_right _ (by omega : (run state).splits ≤ (denote state.value).natDegree - 1))

end Cryptopals.EdfWork63
