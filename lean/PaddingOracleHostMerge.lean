import PaddingOracleHostRefine
import Solution6_48

/-!
Manual insertion sort followed by the source's left-to-right interval union.
The reversed accumulator represents append/update-last without array mutation.
Every transformation preserves the represented set, including overlap,
adjacency, duplicate intervals and empty inputs.
-/

namespace Cryptopals.PaddingOracleHostMerge

open Cryptopals.PaddingIntervals
open Cryptopals.PaddingOracleHistory
open Cryptopals.PaddingOracleHostRefine

def lexBefore (first second : Interval) : Prop :=
  first.1 < second.1 ∨ first.1 = second.1 ∧ first.2 < second.2

instance (first second : Interval) : Decidable (lexBefore first second) := by
  unfold lexBefore
  infer_instance

def insertInterval (fresh : Interval) : List Interval → List Interval
  | [] => [fresh]
  | head :: tail => if lexBefore fresh head then fresh :: head :: tail
      else head :: insertInterval fresh tail

def sortIntervals : List Interval → List Interval
  | [] => []
  | head :: tail => insertInterval head (sortIntervals tail)

theorem insertInterval_mem (fresh value : Interval) (intervals : List Interval) :
    value ∈ insertInterval fresh intervals ↔ value = fresh ∨ value ∈ intervals := by
  induction intervals with
  | nil => simp [insertInterval]
  | cons head tail ih =>
      by_cases hBefore : lexBefore fresh head
      · simp [insertInterval, hBefore]
      · simp [insertInterval, hBefore, ih, or_left_comm]

theorem sortIntervals_mem (value : Interval) (intervals : List Interval) :
    value ∈ sortIntervals intervals ↔ value ∈ intervals := by
  induction intervals with
  | nil => simp [sortIntervals]
  | cons head tail ih => simp [sortIntervals, insertInterval_mem, ih]

private theorem insertInterval_ordered (fresh : Interval) (intervals : List Interval)
    (hOrdered : intervals.Pairwise (fun first second => first.1 ≤ second.1)) :
    (insertInterval fresh intervals).Pairwise (fun first second => first.1 ≤ second.1) := by
  induction intervals with
  | nil => simp [insertInterval]
  | cons head tail ih =>
      have hParts := List.pairwise_cons.mp hOrdered
      by_cases hBefore : lexBefore fresh head
      · have hLower : fresh.1 ≤ head.1 := by unfold lexBefore at hBefore; omega
        simp only [insertInterval, hBefore, ite_true]
        apply List.pairwise_cons.mpr
        refine ⟨?_, hOrdered⟩
        intro value hMember
        rcases List.mem_cons.mp hMember with hEqual | hTail
        · subst value; exact hLower
        · have := hParts.1 value hTail; omega
      · have hLower : head.1 ≤ fresh.1 := by unfold lexBefore at hBefore; omega
        simp only [insertInterval, hBefore, ite_false]
        apply List.pairwise_cons.mpr
        refine ⟨?_, ih hParts.2⟩
        intro value hMember
        rcases (insertInterval_mem fresh value tail).mp hMember with hEqual | hTail
        · subst value; exact hLower
        · exact hParts.1 value hTail

theorem sortIntervals_ordered (intervals : List Interval) :
    (sortIntervals intervals).Pairwise (fun first second => first.1 ≤ second.1) := by
  induction intervals with
  | nil => simp [sortIntervals]
  | cons head tail ih => exact insertInterval_ordered head _ ih

theorem containsAny_cons (head : Interval) (tail : List Interval) (message : Int) :
    ContainsAny (head :: tail) message ↔ Contains head message ∨ ContainsAny tail message := by
  constructor
  · rintro ⟨interval, hMember, hInside⟩
    rcases List.mem_cons.mp hMember with hEqual | hTail
    · subst interval; exact Or.inl hInside
    · exact Or.inr ⟨interval, hTail, hInside⟩
  · rintro (hHead | ⟨interval, hMember, hInside⟩)
    · exact ⟨head, by simp, hHead⟩
    · exact ⟨interval, List.mem_cons_of_mem _ hMember, hInside⟩

private theorem containsAny_nil (message : Int) : ContainsAny [] message ↔ False := by
  simp [ContainsAny]

theorem sortIntervals_exact (intervals : List Interval) (message : Int) :
    ContainsAny (sortIntervals intervals) message ↔ ContainsAny intervals message := by
  simp only [ContainsAny, sortIntervals_mem]

def mergeStep (reversed : List Interval) (next : Interval) : List Interval :=
  match reversed with
  | [] => [next]
  | previous :: done => if next.1 ≤ previous.2 + 1 then
      (previous.1, max previous.2 next.2) :: done else next :: previous :: done

theorem mergeStep_exact (reversed : List Interval) (next : Interval) (message : Int)
    (hBefore : ∀ previous ∈ reversed, previous.1 ≤ next.1) :
    ContainsAny (mergeStep reversed next) message ↔
      ContainsAny reversed message ∨ Contains next message := by
  cases reversed with
  | nil => simp only [mergeStep, containsAny_cons, containsAny_nil, false_or, or_false]
  | cons previous done =>
      by_cases hTouch : next.1 ≤ previous.2 + 1
      · have hMerge := Cryptopals.CompletePaddingOracle.merge_adjacent_exact
          previous.1 previous.2 next.1 next.2 message (hBefore previous (by simp)) hTouch
        simp only [mergeStep, hTouch, ite_true, containsAny_cons, hMerge,
          or_assoc, or_comm]
      · simp only [mergeStep, hTouch, ite_false, containsAny_cons, or_comm]

private theorem mergeStep_below (reversed : List Interval) (next : Interval) (upper : Int)
    (hPrevious : ∀ interval ∈ reversed, interval.1 ≤ upper) (hNext : next.1 ≤ upper) :
    ∀ interval ∈ mergeStep reversed next, interval.1 ≤ upper := by
  intro interval hMember
  cases reversed with
  | nil => have hEqual : interval = next := by simpa only [mergeStep, List.mem_singleton] using hMember
           subst interval; exact hNext
  | cons previous done =>
      by_cases hTouch : next.1 ≤ previous.2 + 1
      · simp only [mergeStep, hTouch, ite_true, List.mem_cons] at hMember
        rcases hMember with hEqual | hDone
        · subst interval; exact hPrevious previous (by simp)
        · exact hPrevious interval (List.mem_cons_of_mem _ hDone)
      · simp only [mergeStep, hTouch, ite_false, List.mem_cons] at hMember
        rcases hMember with hEqual | hEqual | hDone
        · subst interval; exact hNext
        · subst interval; exact hPrevious previous (by simp)
        · exact hPrevious interval (List.mem_cons_of_mem _ hDone)

private theorem mergeFold_exact (pending reversed : List Interval) (message : Int)
    (hOrdered : pending.Pairwise (fun first second => first.1 ≤ second.1))
    (hBefore : ∀ previous ∈ reversed, ∀ next ∈ pending, previous.1 ≤ next.1) :
    ContainsAny (pending.foldl mergeStep reversed) message ↔
      ContainsAny reversed message ∨ ContainsAny pending message := by
  induction pending generalizing reversed with
  | nil => simp [containsAny_nil]
  | cons next rest ih =>
      have hParts := List.pairwise_cons.mp hOrdered
      have hNext : ∀ previous ∈ reversed, previous.1 ≤ next.1 :=
        fun previous hMember => hBefore previous hMember next (by simp)
      have hRest : ∀ previous ∈ mergeStep reversed next, ∀ later ∈ rest, previous.1 ≤ later.1 := by
        intro previous hMember later hLater
        exact mergeStep_below reversed next later.1
          (fun earlier hEarlier => hBefore earlier hEarlier later (List.mem_cons_of_mem _ hLater))
          (hParts.1 later hLater) previous hMember
      simp only [List.foldl_cons]
      rw [ih (mergeStep reversed next) hParts.2 hRest, mergeStep_exact reversed next message hNext,
        containsAny_cons, or_assoc]

def mergeSorted (intervals : List Interval) : List Interval :=
  (intervals.foldl mergeStep []).reverse

theorem mergeSorted_exact (intervals : List Interval) (message : Int)
    (hOrdered : intervals.Pairwise (fun first second => first.1 ≤ second.1)) :
    ContainsAny (mergeSorted intervals) message ↔ ContainsAny intervals message := by
  have hFold := mergeFold_exact intervals [] message hOrdered (by intro previous h; cases h)
  simpa only [mergeSorted, ContainsAny, List.mem_reverse, List.not_mem_nil, false_and,
    exists_false, false_or] using hFold

def refine (intervals : List Interval) (multiplier modulus b : Int) : List Interval :=
  mergeSorted (sortIntervals (rawRefine intervals multiplier modulus b))

theorem refine_exact (intervals : List Interval) (multiplier modulus b message : Int) :
    ContainsAny (refine intervals multiplier modulus b) message ↔
      CandidateAfter intervals multiplier modulus b message := by
  rw [refine, mergeSorted_exact _ _ (sortIntervals_ordered _), sortIntervals_exact]
  exact rawRefine_exact intervals multiplier modulus b message

theorem refine_represents (intervals : List Interval) (history : List Int) (multiplier modulus b : Int)
    (hMultiplier : 0 < multiplier) (hModulus : 0 < modulus) (hB : 0 < b) (hWidth : 3 * b ≤ modulus)
    (hOld : Represents intervals history modulus b) :
    Represents (refine intervals multiplier modulus b) (multiplier :: history) modulus b :=
  advance_represents intervals _ history multiplier modulus b hMultiplier hModulus hB hWidth hOld
    (fun message => refine_exact intervals multiplier modulus b message)

end Cryptopals.PaddingOracleHostMerge
