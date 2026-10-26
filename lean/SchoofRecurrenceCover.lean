import SchoofRecurrenceSchedule
import SchoofBinaryPowerWork
import Mathlib.Data.Finset.Card

set_option autoImplicit false

/-! A logarithmic, dependency-closed cover of all indices reached by either
native division-polynomial recurrence. This is a bound on distinct keys,
not the exponentially larger unmemoized recursion tree. -/
namespace Cryptopals.SchoofRecurrenceCover

open SchoofRecurrenceSchedule

def band (center : Nat) : Finset Nat := Finset.Icc (center-4) (center+4)

def cover (center : Nat) : Finset Nat :=
  band center ∪ if center ≤ 4 then ∅ else cover (center/2)
termination_by center
decreasing_by omega

theorem band_member (center index : Nat) :
    index ∈ band center ↔ center-4 ≤ index ∧ index ≤ center+4 := by
  exact Finset.mem_Icc

theorem band_card (center : Nat) : (band center).card ≤ 9 := by
  rw [band, Nat.card_Icc]
  omega

theorem band_subset (center : Nat) : band center ⊆ cover center := by
  intro index member
  rw [cover]
  exact Finset.mem_union_left _ member

theorem half_subset (center : Nat) (large : 4 < center) :
    cover (center/2) ⊆ cover center := by
  intro index member
  rw [cover, ite_eq_right (by omega : ¬ center ≤ 4)]
  exact Finset.mem_union_right _ member

theorem root_member (center : Nat) : center ∈ cover center := by
  apply band_subset center
  rw [band_member]
  omega

theorem small_member (center index : Nat) (small : index ≤ 4) :
    index ∈ cover center := by
  induction center using Nat.strong_induction_on with
  | h center ih =>
      by_cases low : center ≤ 4
      · apply band_subset center
        rw [band_member]
        omega
      · exact half_subset center (by omega)
          (ih (center/2) (by omega) )

theorem halving_band (center index child : Nat)
    (near : index ∈ band center)
    (lower : index/2-2 ≤ child) (upper : child ≤ index/2+2) :
    child ∈ band (center/2) := by
  rw [band_member] at near ⊢
  omega

theorem dependency_closed (route : Route) (center index child : Nat)
    (inside : index ∈ cover center) (member : child ∈ children route index) :
    child ∈ cover center := by
  induction center using Nat.strong_induction_on with
  | h center ih =>
      rw [cover] at inside
      rcases Finset.mem_union.mp inside with near | lower
      · by_cases low : center ≤ 4
        · apply band_subset center
          have narrow := (band_member center index).mp near
          have smaller := child_descends route index child member
          rw [band_member]
          omega
        · have window := child_window route index child member
          exact half_subset center (by omega)
            (band_subset (center/2) (halving_band center index child near window.2.1 window.2.2))
      · by_cases low : center ≤ 4
        · simp [low] at lower
        · rw [ite_eq_right low] at lower
          exact half_subset center (by omega) (ih (center/2) (by omega) lower)

theorem cover_card (center : Nat) : (cover center).card ≤ 9*(center.size+1) := by
  induction center using Nat.strong_induction_on with
  | h center ih =>
      rw [cover]
      by_cases low : center ≤ 4
      · rw [ite_eq_left low, Finset.union_empty]
        have bound := band_card center
        omega
      · rw [ite_eq_right low]
        have unionBound := Finset.card_union_le (band center) (cover (center/2))
        have smaller := ih (center/2) (by omega)
        have bound := band_card center
        have bits := SchoofBinaryPowerWork.size_half center (by omega)
        omega

def Reached (route : Route) (root index : Nat) : Prop :=
  Relation.ReflTransGen (fun parent child => child ∈ children route parent) root index

theorem reached_inside (route : Route) (root index : Nat)
    (reached : Reached route root index) : index ∈ cover root := by
  induction reached with
  | refl => exact root_member root
  | tail previous edge ih => exact dependency_closed route root _ _ ih edge

theorem reached_le_root (route : Route) (root index : Nat)
    (reached : Reached route root index) : index ≤ root := by
  induction reached with
  | refl => exact Nat.le_refl root
  | tail previous edge ih =>
      have := child_descends route _ _ edge
      omega

theorem distinct_reached_bound (route : Route) (root : Nat) (keys : Finset Nat)
    (actual : ∀ index ∈ keys, Reached route root index) :
    keys.card ≤ 9*(root.size+1) := by
  apply le_trans (Finset.card_le_card _) (cover_card root)
  intro index member
  exact reached_inside route root index (actual index member)

theorem retained_cache_growth (route : Route) (root : Nat)
    (initial inserted : Finset Nat)
    (actual : ∀ index ∈ inserted, Reached route root index) :
    (initial ∪ inserted).card ≤ initial.card+9*(root.size+1) := by
  have unionBound := Finset.card_union_le initial inserted
  have bound := distinct_reached_bound route root inserted actual
  omega

end Cryptopals.SchoofRecurrenceCover
