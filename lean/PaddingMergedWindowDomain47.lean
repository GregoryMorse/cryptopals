import PaddingWindowRefine47

set_option autoImplicit false

namespace Cryptopals.PaddingMergedWindowDomain47

open PaddingIntervals PaddingOracleHostMerge PaddingWindowRefine47

def ValidIntervals (intervals : List Interval) : Prop :=
  ∀ interval ∈ intervals, 0 ≤ interval.1 ∧ interval.1 ≤ interval.2

private theorem merge_step_valid (reversed : List Interval) (next : Interval)
    (valid : ValidIntervals reversed)
    (nextValid : 0 ≤ next.1 ∧ next.1 ≤ next.2) :
    ValidIntervals (mergeStep reversed next) := by
  intro interval member
  cases reversed with
  | nil =>
      have equal : interval = next := by simpa [mergeStep] using member
      subst interval
      exact nextValid
  | cons previous done =>
      by_cases touch : next.1 ≤ previous.2 + 1
      · simp only [mergeStep, touch, ite_true, List.mem_cons] at member
        rcases member with equal | tail
        · subst interval
          have previousValid := valid previous (by simp)
          constructor
          · exact previousValid.1
          · simp only [Int.max_def]
            split <;> omega
        · exact valid interval (List.mem_cons_of_mem _ tail)
      · simp only [mergeStep, touch, ite_false, List.mem_cons] at member
        rcases member with equal | equal | tail
        · subst interval
          exact nextValid
        · subst interval
          exact valid previous (by simp)
        · exact valid interval (List.mem_cons_of_mem _ tail)

private theorem merge_fold_valid (pending reversed : List Interval)
    (valid : ValidIntervals reversed) (pendingValid : ValidIntervals pending) :
    ValidIntervals (pending.foldl mergeStep reversed) := by
  induction pending generalizing reversed with
  | nil => simpa using valid
  | cons next rest ih =>
      have nextValid := pendingValid next (by simp)
      have restValid : ValidIntervals rest := by
        intro interval member
        exact pendingValid interval (List.mem_cons_of_mem _ member)
      simpa only [List.foldl_cons] using
        ih (mergeStep reversed next)
          (merge_step_valid reversed next valid nextValid) restValid

theorem merge_sorted_valid (intervals : List Interval)
    (valid : ValidIntervals intervals) :
    ValidIntervals (mergeSorted intervals) := by
  intro interval member
  apply merge_fold_valid intervals [] (by intro value member; cases member) valid
  simpa only [mergeSorted, List.mem_reverse] using member

private def ReverseSeparated (intervals : List Interval) : Prop :=
  intervals.Pairwise (fun newer older => older.2 < newer.1)

private theorem merge_step_lower (reversed : List Interval) (next : Interval)
    (bound : Int) (earlier : ∀ interval ∈ reversed, interval.1 ≤ bound)
    (later : next.1 ≤ bound) :
    ∀ interval ∈ mergeStep reversed next, interval.1 ≤ bound := by
  intro interval member
  cases reversed with
  | nil =>
      have equal : interval = next := by simpa [mergeStep] using member
      subst interval
      exact later
  | cons previous done =>
      by_cases touch : next.1 ≤ previous.2 + 1
      · simp only [mergeStep, touch, ite_true, List.mem_cons] at member
        rcases member with equal | tail
        · subst interval
          exact earlier previous (by simp)
        · exact earlier interval (List.mem_cons_of_mem _ tail)
      · simp only [mergeStep, touch, ite_false, List.mem_cons] at member
        rcases member with equal | equal | tail
        · subst interval
          exact later
        · subst interval
          exact earlier previous (by simp)
        · exact earlier interval (List.mem_cons_of_mem _ tail)

private theorem merge_step_separated (reversed : List Interval) (next : Interval)
    (separated : ReverseSeparated reversed)
    (before : ∀ interval ∈ reversed, interval.1 ≤ next.1) :
    ReverseSeparated (mergeStep reversed next) := by
  cases reversed with
  | nil => simp [ReverseSeparated, mergeStep]
  | cons previous done =>
      have parts := List.pairwise_cons.mp separated
      by_cases touch : next.1 ≤ previous.2 + 1
      · simp only [mergeStep, touch, ite_true]
        apply List.pairwise_cons.mpr
        constructor
        · intro interval member
          exact parts.1 interval member
        · exact parts.2
      · simp only [mergeStep, touch, ite_false]
        apply List.pairwise_cons.mpr
        constructor
        · intro interval member
          rcases List.mem_cons.mp member with equal | tail
          · subst interval
            omega
          · have ordered := parts.1 interval tail
            have later := before previous (by simp)
            omega
        · exact separated

private theorem merge_fold_separated (pending reversed : List Interval)
    (ordered : pending.Pairwise (fun first second => first.1 ≤ second.1))
    (before : ∀ previous ∈ reversed, ∀ next ∈ pending, previous.1 ≤ next.1)
    (separated : ReverseSeparated reversed) :
    ReverseSeparated (pending.foldl mergeStep reversed) := by
  induction pending generalizing reversed with
  | nil => simpa using separated
  | cons next rest ih =>
      have parts := List.pairwise_cons.mp ordered
      have beforeNext : ∀ previous ∈ reversed, previous.1 ≤ next.1 :=
        fun previous member => before previous member next (by simp)
      have beforeRest :
          ∀ previous ∈ mergeStep reversed next,
            ∀ later ∈ rest, previous.1 ≤ later.1 := by
        intro previous member later laterMember
        exact merge_step_lower reversed next later.1
          (fun earlier earlierMember =>
            before earlier earlierMember later (List.mem_cons_of_mem _ laterMember))
          (parts.1 later laterMember) previous member
      simpa only [List.foldl_cons] using
        ih (mergeStep reversed next) parts.2 beforeRest
          (merge_step_separated reversed next separated beforeNext)

theorem merge_sorted_separated (intervals : List Interval)
    (ordered : intervals.Pairwise (fun first second => first.1 ≤ second.1)) :
    (mergeSorted intervals).Pairwise
      (fun first second => first.2 < second.1) := by
  unfold mergeSorted
  rw [List.pairwise_reverse]
  exact merge_fold_separated intervals [] ordered
    (by intro previous member; cases member)
    (by simp [ReverseSeparated])

theorem window_raw_valid (intervals : List Interval)
    (multiplier modulus lower upper : Int) (valid : ValidIntervals intervals) :
    ValidIntervals (windowRawRefine intervals multiplier modulus lower upper) := by
  intro proposal member
  obtain ⟨interval, intervalMember, localMember⟩ := List.mem_flatMap.mp member
  obtain ⟨quotient, quotientMember, retained⟩ :=
    List.mem_filterMap.mp localMember
  have inputNonnegative := (valid interval intervalMember).1
  let candidate := windowRange interval multiplier quotient modulus lower upper
  by_cases kept : candidate.1 ≤ candidate.2
  · have equal : candidate = proposal := by
      simpa only [windowRetain, candidate, kept, ite_true, Option.some.injEq]
        using retained
    subst proposal
    have lowerBound : 0 ≤ candidate.1 := by
      unfold candidate windowRange
      simp only [Int.max_def]
      split <;> omega
    exact ⟨lowerBound, kept⟩
  · simp only [windowRetain, candidate, kept, ite_false, reduceCtorEq]
      at retained

theorem window_refine_valid (intervals : List Interval)
    (multiplier modulus lower upper : Int) (valid : ValidIntervals intervals) :
    ValidIntervals (windowRefine intervals multiplier modulus lower upper) := by
  unfold windowRefine
  apply merge_sorted_valid
  intro interval member
  exact window_raw_valid intervals multiplier modulus lower upper valid
    interval ((sortIntervals_mem interval _).mp member)

theorem window_refine_separated (intervals : List Interval)
    (multiplier modulus lower upper : Int) :
    (windowRefine intervals multiplier modulus lower upper).Pairwise
      (fun first second => first.2 < second.1) := by
  unfold windowRefine
  exact merge_sorted_separated _ (sortIntervals_ordered _)

end Cryptopals.PaddingMergedWindowDomain47
