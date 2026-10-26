import Mathlib.Data.Finset.Interval
import Mathlib.Order.Interval.Finset.Nat
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! Literal dependency schedules of the tagged and division-free recurrences.
Repeated reads and their order are retained. No polynomial oracle is used. -/
namespace Cryptopals.SchoofRecurrenceSchedule

inductive Route where
  | tagged
  | divisionFree
  deriving DecidableEq, Repr

def children (route : Route) (n : Nat) : List Nat :=
  if n ≤ 4 then [] else
    let m := n / 2
    if n % 2 = 1 then [m+2, m, m-1, m+1] else
      match route with
      | .tagged => [m+2, m-1, m-1, m-2, m+1, m+1, m]
      | .divisionFree => [m-1, m-1, m+2, m-2, m+1, m+1, m]

theorem base_children (route : Route) (n : Nat) (small : n ≤ 4) :
    children route n = [] := by
  simp only [children, ite_eq_left small]

theorem odd_children (route : Route) (n : Nat) (large : 4 < n) (odd : n%2=1) :
    children route n = [n/2+2,n/2,n/2-1,n/2+1] := by
  simp only [children, ite_eq_right (by omega : ¬ n ≤ 4), ite_eq_left odd]

theorem tagged_even_children (n : Nat) (large : 4 < n) (even : n%2≠1) :
    children .tagged n = [n/2+2,n/2-1,n/2-1,n/2-2,n/2+1,n/2+1,n/2] := by
  simp only [children, ite_eq_right (by omega : ¬ n ≤ 4), ite_eq_right even]

theorem free_even_children (n : Nat) (large : 4 < n) (even : n%2≠1) :
    children .divisionFree n = [n/2-1,n/2-1,n/2+2,n/2-2,n/2+1,n/2+1,n/2] := by
  simp only [children, ite_eq_right (by omega : ¬ n ≤ 4), ite_eq_right even]

theorem children_length (route : Route) (n : Nat) :
    (children route n).length = if n ≤ 4 then 0 else if n%2=1 then 4 else 7 := by
  unfold children
  split
  · rfl
  · split
    · rfl
    · cases route <;> rfl

theorem children_length_bound (route : Route) (n : Nat) :
    (children route n).length ≤ 7 := by
  rw [children_length]
  split <;> (try split) <;> omega

theorem child_window (route : Route) (n child : Nat)
    (member : child ∈ children route n) :
    4 < n ∧ n/2-2 ≤ child ∧ child ≤ n/2+2 := by
  unfold children at member
  split at member
  · simp only [List.not_mem_nil] at member
  · rename_i large
    have h : 4 < n := by omega
    split at member
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl | rfl | rfl <;> omega
    · cases route <;>
        simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      all_goals rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> omega

theorem child_descends (route : Route) (n child : Nat)
    (member : child ∈ children route n) : child < n := by
  have := child_window route n child member
  omega

theorem child_positive (route : Route) (n child : Nat)
    (member : child ∈ children route n) : 0 < child := by
  unfold children at member
  split at member
  · simp only [List.not_mem_nil] at member
  · rename_i large
    split at member
    · simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl | rfl | rfl <;> omega
    · rename_i even
      have : 6 ≤ n := by omega
      cases route <;>
        simp only [List.mem_cons, List.not_mem_nil, or_false] at member
      all_goals rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> omega

theorem routes_same_members (n child : Nat) :
    child ∈ children .tagged n ↔ child ∈ children .divisionFree n := by
  unfold children
  split
  · rfl
  · split
    · rfl
    · simp only [List.mem_cons, List.not_mem_nil, or_false]
      tauto

theorem even_repeated_left (route : Route) (n : Nat) (large : 4 < n) (even : n%2≠1) :
    (children route n).count (n/2-1) = 2 := by
  have half : 3 ≤ n/2 := by omega
  cases route <;>
    simp [tagged_even_children, free_even_children, large, even,
      show n/2+2 ≠ n/2-1 by omega, show n/2+1 ≠ n/2-1 by omega,
      show n/2-2 ≠ n/2-1 by omega, show n/2 ≠ n/2-1 by omega]

theorem even_repeated_right (route : Route) (n : Nat) (large : 4 < n) (even : n%2≠1) :
    (children route n).count (n/2+1) = 2 := by
  cases route <;>
    simp [tagged_even_children, free_even_children, large, even,
      show n/2-1 ≠ n/2+1 by omega,
      show n/2-2 ≠ n/2+1 by omega]

end Cryptopals.SchoofRecurrenceSchedule
