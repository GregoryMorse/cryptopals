import PaddingSingleExactBudget47

set_option autoImplicit false

namespace Cryptopals.PaddingRefinementWork47

open PaddingIntervals PaddingOracleHostRefine PaddingOracleHostMerge
open PaddingOracleSourceTrace PaddingSourceController

/-- Exact number of quotients inspected for one input interval. -/
def quotientCount (interval : Interval) (multiplier modulus b : Int) : Nat :=
  let first := max 0 (ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus)
  let last := (interval.2 * multiplier - 2 * b) / modulus
  (last - first + 1).toNat

/-- Exact number of quotient positions entered by the raw refinement loops. -/
def proposalCount : List Interval → Int → Int → Int → Nat
  | [], _, _, _ => 0
  | interval :: rest, multiplier, modulus, b =>
      quotientCount interval multiplier modulus b +
        proposalCount rest multiplier modulus b

theorem intRange_length (first last : Int) :
    (intRange first last).length = (last - first + 1).toNat := by
  simp [intRange]

theorem filterMap_length_le {α β : Type} (f : α → Option β) :
    ∀ items : List α, (items.filterMap f).length ≤ items.length
  | [] => by simp
  | item :: rest => by
      have lower := filterMap_length_le f rest
      cases h : f item with
      | none =>
          simp only [List.filterMap_cons, h, List.length_cons]
          omega
      | some value =>
          simp only [List.filterMap_cons, h, List.length_cons]
          omega

theorem refineOne_length_le (interval : Interval)
    (multiplier modulus b : Int) :
    (refineOne interval multiplier modulus b).length ≤
      quotientCount interval multiplier modulus b := by
  unfold refineOne quotientCount
  simpa only [intRange_length] using
    filterMap_length_le
      (fun quotient => retainProposal interval multiplier quotient modulus b)
      (intRange
        (max 0 (ceilDiv (interval.1 * multiplier - (3 * b - 1)) modulus))
        ((interval.2 * multiplier - 2 * b) / modulus))

theorem rawRefine_length_le (intervals : List Interval)
    (multiplier modulus b : Int) :
    (rawRefine intervals multiplier modulus b).length ≤
      proposalCount intervals multiplier modulus b := by
  induction intervals with
  | nil => simp [rawRefine, proposalCount]
  | cons interval rest ih =>
      simp only [rawRefine, List.flatMap_cons, List.length_append,
        proposalCount]
      change (refineOne interval multiplier modulus b).length +
        (rawRefine rest multiplier modulus b).length ≤
          quotientCount interval multiplier modulus b +
            proposalCount rest multiplier modulus b
      have one := refineOne_length_le interval multiplier modulus b
      omega

theorem insertInterval_length (fresh : Interval) :
    ∀ intervals : List Interval,
      (insertInterval fresh intervals).length = intervals.length + 1
  | [] => by simp [insertInterval]
  | head :: tail => by
      simp only [insertInterval]
      split
      · simp
      · simp only [List.length_cons, insertInterval_length fresh tail]

theorem sortIntervals_length : ∀ intervals : List Interval,
    (sortIntervals intervals).length = intervals.length
  | [] => by simp [sortIntervals]
  | head :: tail => by
      simp only [sortIntervals, insertInterval_length head,
        sortIntervals_length tail, List.length_cons]

/-- The list insertion used by `sortIntervals`, instrumented with the number
    of comparisons of interval starting points. -/
def insertMeasured (fresh : Interval) : List Interval → List Interval × Nat
  | [] => ([fresh], 0)
  | head :: tail =>
      if lexBefore fresh head then (fresh :: head :: tail, 1)
      else
        let later := insertMeasured fresh tail
        (head :: later.1, later.2 + 1)

theorem insertMeasured_fst (fresh : Interval) :
    ∀ intervals : List Interval,
      (insertMeasured fresh intervals).1 = insertInterval fresh intervals
  | [] => rfl
  | head :: tail => by
      by_cases before : lexBefore fresh head
      · simp [insertMeasured, insertInterval, before]
      · simp [insertMeasured, insertInterval, before,
          insertMeasured_fst fresh tail]

theorem insertMeasured_count_le (fresh : Interval) :
    ∀ intervals : List Interval,
      (insertMeasured fresh intervals).2 ≤ intervals.length
  | [] => by simp [insertMeasured]
  | head :: tail => by
      by_cases before : lexBefore fresh head
      · simp [insertMeasured, before]
      · have smaller := insertMeasured_count_le fresh tail
        simp only [insertMeasured, before, ↓reduceIte, List.length_cons]
        omega

/-- Instrument the exact insertion-sort recursion used by the executable
    interval merge route. -/
def sortMeasured : List Interval → List Interval × Nat
  | [] => ([], 0)
  | head :: tail =>
      let later := sortMeasured tail
      let inserted := insertMeasured head later.1
      (inserted.1, later.2 + inserted.2)

theorem sortMeasured_fst : ∀ intervals : List Interval,
    (sortMeasured intervals).1 = sortIntervals intervals
  | [] => rfl
  | head :: tail => by
      simp [sortMeasured, sortIntervals, insertMeasured_fst,
        sortMeasured_fst tail]

theorem sortMeasured_count_le_square : ∀ intervals : List Interval,
    (sortMeasured intervals).2 ≤ intervals.length * intervals.length
  | [] => by simp [sortMeasured]
  | head :: tail => by
      have tailBound := sortMeasured_count_le_square tail
      have insertBound := insertMeasured_count_le head (sortMeasured tail).1
      have lengthSame : (sortMeasured tail).1.length = tail.length := by
        rw [sortMeasured_fst, sortIntervals_length]
      rw [lengthSame] at insertBound
      change (sortMeasured tail).2 +
        (insertMeasured head (sortMeasured tail).1).2 ≤
          (tail.length + 1) * (tail.length + 1)
      have upper : tail.length * tail.length + tail.length ≤
          (tail.length + 1) * (tail.length + 1) := by
        simp only [Nat.add_mul, Nat.mul_add, Nat.one_mul, Nat.mul_one]
        omega
      exact Nat.le_trans (Nat.add_le_add tailBound insertBound) upper

theorem mergeStep_length_le (reversed : List Interval) (next : Interval) :
    (mergeStep reversed next).length ≤ reversed.length + 1 := by
  cases reversed with
  | nil => simp [mergeStep]
  | cons previous done =>
      simp only [mergeStep]
      split <;> simp

theorem mergeFold_length_le : ∀ (pending reversed : List Interval),
    (pending.foldl mergeStep reversed).length ≤
      reversed.length + pending.length
  | [], reversed => by simp
  | next :: rest, reversed => by
      simp only [List.foldl_cons, List.length_cons]
      have tailBound := mergeFold_length_le rest (mergeStep reversed next)
      have stepBound := mergeStep_length_le reversed next
      omega

theorem mergeSorted_length_le (intervals : List Interval) :
    (mergeSorted intervals).length ≤ intervals.length := by
  simpa [mergeSorted] using
    mergeFold_length_le intervals []

theorem refine_length_le (intervals : List Interval)
    (multiplier modulus b : Int) :
    (refine intervals multiplier modulus b).length ≤
      proposalCount intervals multiplier modulus b := by
  change (mergeSorted (sortIntervals
    (rawRefine intervals multiplier modulus b))).length ≤ _
  calc
    _ ≤ (sortIntervals (rawRefine intervals multiplier modulus b)).length :=
      mergeSorted_length_le _
    _ = (rawRefine intervals multiplier modulus b).length :=
      sortIntervals_length _
    _ ≤ _ := rawRefine_length_le intervals multiplier modulus b

/-- The actual insertion sort performs no more than the square of the
    quotient positions enumerated by raw refinement. -/
theorem refine_sort_comparisons_le (intervals : List Interval)
    (multiplier modulus b : Int) :
    (sortMeasured (rawRefine intervals multiplier modulus b)).2 ≤
      proposalCount intervals multiplier modulus b *
        proposalCount intervals multiplier modulus b := by
  have sorted := sortMeasured_count_le_square
    (rawRefine intervals multiplier modulus b)
  have raw := rawRefine_length_le intervals multiplier modulus b
  exact Nat.le_trans sorted (Nat.mul_le_mul raw raw)

/-- One actual controller transition cannot store more intervals than the
    number of quotient positions entered by its mathematical refinement. -/
theorem selectedStep_interval_count (modulus b : Int) (state : State)
    (selection : PaddingSourceSingle.Search) (hit : Int) :
    (selectedStep modulus b state selection hit).after.length ≤
      proposalCount state.intervals hit modulus b := by
  simpa only [selectedStep] using
    refine_length_le state.intervals hit modulus b

end Cryptopals.PaddingRefinementWork47
