import Mathlib.GroupTheory.OrderOfElement
import Lean.Elab.Tactic.Omega
import Mathlib.Tactic.Ring

set_option autoImplicit false

/-! The finite distance-recording part of Pollard's interval method.
Every jump schedule is admitted; no random-landing premise is introduced.
Work counts walk updates separately from powering and table operations. -/
namespace Cryptopals.FiniteIntervalWalk

abbrev State (G : Type*) := G × Nat

variable {G : Type*} [CommGroup G]

def advance (base : G) (jump : G → Nat) (state : State G) : State G :=
  (state.1 * base^(jump state.1), state.2 + jump state.1)

def cachedAdvance (jump : G → Nat) (points : G → G) (state : State G) : State G :=
  (state.1 * points state.1, state.2 + jump state.1)

theorem cached_advance_eq (base : G) (jump : G → Nat) (points : G → G)
    (exactEntries : ∀ point, points point = base^(jump point)) (state : State G) :
    cachedAdvance jump points state = advance base jump state := by
  simp only [cachedAdvance, advance, exactEntries]

theorem advance_invariant (base origin : G) (jump : G → Nat) (state : State G)
    (invariant : state.1 = origin * base^state.2) :
    (advance base jump state).1 = origin * base^(advance base jump state).2 := by
  change state.1 * base^(jump state.1) = origin * base^(state.2 + jump state.1)
  rw [pow_add, ← mul_assoc, ← invariant]

def walk (base : G) (jump : G → Nat) : Nat → State G → State G
  | 0, state => state
  | fuel+1, state => walk base jump fuel (advance base jump state)

theorem walk_invariant (base origin : G) (jump : G → Nat) (fuel : Nat) (state : State G)
    (invariant : state.1 = origin * base^state.2) :
    (walk base jump fuel state).1 = origin * base^(walk base jump fuel state).2 := by
  induction fuel generalizing state with
  | zero => exact invariant
  | succ fuel ih => exact ih _ (advance_invariant base origin jump state invariant)

theorem walk_distance_monotone (base : G) (jump : G → Nat) (fuel : Nat) (state : State G) :
    state.2 ≤ (walk base jump fuel state).2 := by
  induction fuel generalizing state with
  | zero => exact Nat.le_refl _
  | succ fuel ih =>
      exact (Nat.le_add_right state.2 _).trans (ih (advance base jump state))

theorem walk_distance_le (base : G) (jump : G → Nat) (fuel maximum : Nat)
    (bounded : ∀ point, jump point ≤ maximum) (state : State G) :
    (walk base jump fuel state).2 ≤ state.2 + fuel*maximum := by
  induction fuel generalizing state with
  | zero => simp only [walk, Nat.zero_mul, Nat.add_zero, le_refl]
  | succ fuel ih =>
      have tail := ih (advance base jump state)
      have stepBound := bounded state.1
      simp only [advance] at tail
      change (walk base jump fuel (advance base jump state)).2 ≤ _
      calc
        _ ≤ state.2 + jump state.1 + fuel*maximum := tail
        _ ≤ state.2 + maximum + fuel*maximum := by omega
        _ = state.2 + (fuel+1)*maximum := by ring

theorem tame_invariant (base : G) (jump : G → Nat) (upper fuel : Nat) :
    (walk base jump fuel (base^upper, 0)).1 =
      base^(upper + (walk base jump fuel (base^upper, 0)).2) := by
  simpa only [pow_add] using
    walk_invariant base (base^upper) jump fuel (base^upper, 0) (by simp)

theorem wild_invariant (base target : G) (jump : G → Nat) (fuel : Nat) :
    (walk base jump fuel (target, 0)).1 =
      target * base^(walk base jump fuel (target, 0)).2 :=
  walk_invariant base target jump fuel (target, 0) (by simp)

theorem collision_equation (base target : G) (upper : Nat) (tame wild : State G)
    (tameValue : tame.1 = base^(upper+tame.2))
    (wildValue : wild.1 = target*base^wild.2) (same : tame.1 = wild.1)
    (nonnegative : wild.2 ≤ upper+tame.2) :
    base^(upper+tame.2-wild.2) = target := by
  have factors : base^(upper+tame.2-wild.2) * base^wild.2 = target * base^wild.2 := by
    rw [← pow_add, Nat.sub_add_cancel nonnegative, ← tameValue, same, wildValue]
  exact mul_right_cancel factors

variable [DecidableEq G]

def candidate (base target : G) (lower upper tameDistance wildDistance : Nat) : Option Nat :=
  if wildDistance ≤ upper+tameDistance then
    let value := upper+tameDistance-wildDistance
    if lower ≤ value ∧ value ≤ upper ∧ base^value = target then some value else none
  else none

theorem candidate_sound (base target : G) (lower upper tameDistance wildDistance value : Nat)
    (returned : candidate base target lower upper tameDistance wildDistance = some value) :
    lower ≤ value ∧ value ≤ upper ∧ base^value = target := by
  by_cases nonnegative : wildDistance ≤ upper+tameDistance
  · simp only [candidate, nonnegative, ite_true] at returned
    by_cases accepted : lower ≤ upper+tameDistance-wildDistance ∧
        upper+tameDistance-wildDistance ≤ upper ∧ base^(upper+tameDistance-wildDistance) = target
    · simp only [accepted] at returned
      cases returned
      exact accepted
    · simp only [accepted, ite_false] at returned
      cases returned
  · simp only [candidate, nonnegative, ite_false] at returned
    cases returned

theorem candidate_of_collision (base target : G) (lower upper : Nat) (tame wild : State G)
    (tameValue : tame.1 = base^(upper+tame.2))
    (wildValue : wild.1 = target*base^wild.2) (same : tame.1 = wild.1)
    (nonnegative : wild.2 ≤ upper+tame.2)
    (bounds : lower ≤ upper+tame.2-wild.2 ∧ upper+tame.2-wild.2 ≤ upper) :
    candidate base target lower upper tame.2 wild.2 = some (upper+tame.2-wild.2) := by
  have equation := collision_equation base target upper tame wild tameValue wildValue same nonnegative
  simp only [candidate, nonnegative, bounds.1, bounds.2, equation, and_self, ite_true]

/-- The distance guard precedes the update; a collision is tested after
the update, including the possible final overshoot, exactly as in the loop. -/
def chase (base target : G) (jump : G → Nat) (lower upper limit : Nat) (tame : State G) :
    Nat → State G → Option Nat × Nat
  | 0, _ => (none, 0)
  | fuel+1, state =>
      if limit < state.2 then (none, 0) else
        let next := advance base jump state
        if next.1 = tame.1 then
          (candidate base target lower upper tame.2 next.2, 1)
        else
          let tail := chase base target jump lower upper limit tame fuel next
          (tail.1, tail.2+1)

theorem chase_sound (base target : G) (jump : G → Nat) (lower upper limit fuel value : Nat)
    (tame state : State G)
    (returned : (chase base target jump lower upper limit tame fuel state).1 = some value) :
    lower ≤ value ∧ value ≤ upper ∧ base^value = target := by
  induction fuel generalizing state with
  | zero => cases returned
  | succ fuel ih =>
      by_cases escaped : limit < state.2
      · simp only [chase, escaped, ite_true] at returned
        cases returned
      · by_cases collision : (advance base jump state).1 = tame.1
        · simp only [chase, escaped, collision, ite_true, ite_false] at returned
          exact candidate_sound base target lower upper tame.2 (advance base jump state).2 value returned
        · simp only [chase, escaped, collision, ite_false] at returned
          exact ih _ returned

theorem chase_cost_le (base target : G) (jump : G → Nat) (lower upper limit fuel : Nat)
    (tame state : State G) :
    (chase base target jump lower upper limit tame fuel state).2 ≤ fuel := by
  induction fuel generalizing state with
  | zero => exact Nat.le_refl _
  | succ fuel ih =>
      have tail := ih (advance base jump state)
      simp only [chase]
      split_ifs <;> omega

theorem chase_distance_budget (base target : G) (jump : G → Nat)
    (positive : ∀ point, 0 < jump point) (lower upper limit fuel : Nat) (tame state : State G) :
    (chase base target jump lower upper limit tame fuel state).2 ≤ limit+1-state.2 := by
  induction fuel generalizing state with
  | zero => exact Nat.zero_le _
  | succ fuel ih =>
      have tail : (chase base target jump lower upper limit tame fuel (advance base jump state)).2 ≤
          limit+1-(state.2+jump state.1) := ih (advance base jump state)
      have stepPositive := positive state.1
      simp only [chase]
      split_ifs <;> omega

theorem chase_at_collision (base target : G) (jump : G → Nat)
    (lower upper limit fuel : Nat) (tame state : State G)
    (tameValue : tame.1 = base^(upper+tame.2))
    (wildValue : state.1 = target*base^state.2) (notEscaped : state.2 ≤ limit)
    (collision : (advance base jump state).1 = tame.1)
    (nonnegative : (advance base jump state).2 ≤ upper+tame.2)
    (bounds : lower ≤ upper+tame.2-(advance base jump state).2 ∧
      upper+tame.2-(advance base jump state).2 ≤ upper) :
    chase base target jump lower upper limit tame (fuel+1) state =
      (some (upper+tame.2-(advance base jump state).2), 1) := by
  have updated := advance_invariant base target jump state wildValue
  have accepted := candidate_of_collision base target lower upper tame (advance base jump state)
    tameValue updated collision.symm nonnegative bounds
  simp only [chase, Nat.not_lt_of_ge notEscaped, collision, accepted, ite_false, ite_true]

end Cryptopals.FiniteIntervalWalk
