import SchoofNewtonSourceGuard

/-! The actual reciprocal-cache lifecycle: keep precision across short
requests, extend only for a long fast reduction, check high coefficients,
and retain the grown cache. Every finite call sequence refines the manual
reducer, starting from the proved [1] cache rather than assumed snapshots. -/
namespace Cryptopals.SchoofStatefulReduction

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofSourceSplitSelection
open Cryptopals.SchoofPreparedHost
open Cryptopals.SchoofReducerDispatch
open Cryptopals.SchoofNewtonInteger
open Cryptopals.SchoofNewtonListBridge
open Cryptopals.SchoofNewtonCache
open Cryptopals.SchoofNewtonOutput
open Cryptopals.SchoofNewtonSourceGuard

structure State (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) where
  values : List Int
  positive : 0 < values.length
  correct : X ^ values.length ∣
    1 - SchoofTorsionRing.fromCoefficients (castCoefficients p (List.reverse (initial ++ [1]))) *
      SchoofTorsionRing.fromCoefficients (castCoefficients p values)

theorem reversed_modulus (p : Nat) (initial : List Int) :
    poly p (List.reverse (initial ++ [1])) = (poly p (initial ++ [1])).reflect initial.length := by
  dsimp only [poly]
  rw [cast_reverse, reverse_eq_reflect _ (by simp [castCoefficients_length]), castCoefficients_length]
  simp only [List.length_append, List.length_singleton, Nat.add_sub_cancel_right]

def initialState (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) : State p initial :=
  ⟨[1], by decide, by
    change X ^ ([1] : List Int).length ∣ 1 - poly p (List.reverse (initial ++ [1])) * poly p [1]
    rw [reversed_modulus]
    exact initial_cache_correct p initial⟩

theorem State.reflected_correct (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) : X ^ cache.values.length ∣
      1 - (poly p (initial ++ [1])).reflect initial.length * poly p cache.values := by
  rw [← reversed_modulus p initial]
  exact cache.correct

def State.grow (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) (requested : Nat) : State p initial where
  values := growCache p (List.reverse (initial ++ [1])) requested cache.values
  positive := by
    have bound := growCache_length_nondecreasing p (List.reverse (initial ++ [1])) requested cache.values cache.positive
    have positive := cache.positive
    omega
  correct := by
    exact growCache_correct p (List.reverse (initial ++ [1])) requested cache.values cache.correct

theorem growFuel_width_le_max (p : Nat) (a : List Int) (requested fuel : Nat)
    (state : Nat × List Int) :
    (growFuel p a requested fuel state).1 ≤ max state.1 requested := by
  induction fuel generalizing state with
  | zero => exact Nat.le_max_left _ _
  | succ fuel ih =>
    simp only [growFuel]
    split
    · have bound := ih (min (2 * state.1) requested,
        integerNewtonStep p a state.2 (min (2 * state.1) requested))
      have nextBound := min_le_right (2 * state.1) requested
      dsimp only at bound
      omega
    · exact Nat.le_max_left _ _

theorem growCache_length_max (p : Nat) (a : List Int) (requested : Nat) (cache : List Int)
    (positive : 0 < cache.length) :
    (growCache p a requested cache).length = max cache.length requested := by
  have oldBound := growCache_length_nondecreasing p a requested cache positive
  have requestedBound := growCache_length_at_least_requested p a requested cache positive
  have widthBound := growFuel_width_le_max p a requested (requested - cache.length) (cache.length, cache)
  have retained := growFuel_length p a requested (requested - cache.length) (cache.length, cache) rfl
  have upper : (growCache p a requested cache).length ≤ max cache.length requested := by
    dsimp only [growCache]
    rw [retained]
    exact widthBound
  exact Nat.le_antisymm upper (max_le oldBound requestedBound)

theorem grow_length_max (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) (requested : Nat) :
    (cache.grow p initial requested).values.length = max cache.values.length requested :=
  growCache_length_max p (List.reverse (initial ++ [1])) requested cache.values cache.positive

theorem grow_preserves_long_cache (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) (requested : Nat) (longEnough : requested ≤ cache.values.length) :
    (cache.grow p initial requested).values = cache.values :=
  growCache_preserves_long_cache p (List.reverse (initial ++ [1])) requested cache.values longEnough

def nextCache (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) (values : List Int) : State p initial :=
  if 96 ≤ initial.length ∧ initial.length < (input backend p values).length then
    cache.grow p initial ((input backend p values).length - initial.length)
  else cache

def checkedCall (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) (values : List Int) : Option (List Int × State p initial) :=
  if 96 ≤ initial.length then
    let source := input backend p values
    if source.length ≤ initial.length then some (normalizeFieldArray p source, cache)
    else if highGuard p initial.length source (sourceProduct p initial source cache.values) then
      let next := cache.grow p initial (source.length - initial.length)
      some (fastOutput p initial.length (initial ++ [1]) source
        (next.values.take (source.length - initial.length)), next)
    else none
  else some (reducer backend p initial values, cache)

theorem checkedCall_result (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (cache : State p initial) (values : List Int) :
    checkedCall backend p initial cache values =
      some (reducer backend p initial values, nextCache backend p initial cache values) := by
  have reflected := cache.reflected_correct p initial
  have output := dispatch_eq_manual backend p initial cache.values values cache.positive reflected
  by_cases fast : 96 ≤ initial.length
  · by_cases short : (input backend p values).length ≤ initial.length
    · have out : normalizeFieldArray p (input backend p values) = reducer backend p initial values := by
        simpa only [dispatch, ite_eq_left fast, ite_eq_left short] using output
      simp only [checkedCall, ite_eq_left fast, ite_eq_left short, out, nextCache,
        Nat.not_lt_of_ge short, and_false, ↓reduceIte]
    · have long : initial.length < (input backend p values).length := by omega
      have accepted := high_guard_accepts p initial (input backend p values) cache.values
        (by omega) long cache.positive reflected
      have out : fastOutput p initial.length (initial ++ [1]) (input backend p values)
          ((cache.grow p initial ((input backend p values).length - initial.length)).values.take
            ((input backend p values).length - initial.length)) = reducer backend p initial values := by
        change cachedFastOutput p initial.length (initial ++ [1]) (input backend p values) cache.values = _
        simpa only [dispatch, ite_eq_left fast, ite_eq_right short] using output
      simp only [checkedCall, ite_eq_right short, accepted, ↓reduceIte, out,
        nextCache, fast, long, and_self]
  · simp only [checkedCall, nextCache, fast, false_and, ↓reduceIte]

def run (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    List (List Int) → State p initial → Option (List (List Int) × State p initial)
  | [], cache => some ([], cache)
  | values :: rest, cache =>
    (checkedCall backend p initial cache values).bind fun result =>
      (run backend p initial rest result.2).map fun tail => (result.1 :: tail.1, tail.2)

theorem run_result (backend : Backend) (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (inputs : List (List Int)) (cache : State p initial) :
    run backend p initial inputs cache = some (inputs.map (reducer backend p initial),
      inputs.foldl (nextCache backend p initial) cache) := by
  induction inputs generalizing cache with
  | nil => rfl
  | cons values rest ih =>
    simp only [run, checkedCall_result, Option.bind_some, ih, Option.map_some,
      List.map_cons, List.foldl_cons]

end Cryptopals.SchoofStatefulReduction
