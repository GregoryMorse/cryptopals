import SchoofNewtonInteger

/-! Early-stopping and cached-prefix correctness for the integer Newton
    reciprocal used by the Python and C# Schoof reducers. -/

namespace Cryptopals.SchoofNewtonCache

open Polynomial
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofNewtonInteger
open Cryptopals.SchoofNewtonInverse
open Cryptopals.SchoofNewtonListBridge

/-- Model the hosts' `while len(inverse) < requested` guard. Fuel bounds
    recursion; the guard prevents updates after the requested width. -/
def growFuel (p : ℕ) (a : List ℤ) (requested : ℕ) :
    ℕ → (ℕ × List ℤ) → (ℕ × List ℤ)
  | 0, state => state
  | fuel + 1, state =>
      if state.1 < requested then
        let next := min (2 * state.1) requested
        growFuel p a requested fuel
          (next, integerNewtonStep p a state.2 next)
      else state

theorem integerNewtonStep_length (p : ℕ)
    (a inverse : List ℤ) (width : ℕ) :
    (integerNewtonStep p a inverse width).length = width :=
  paddedTake_length width _

theorem growFuel_length (p : ℕ) (a : List ℤ) (requested fuel : ℕ)
    (state : ℕ × List ℤ) (initialLength : state.2.length = state.1) :
    (growFuel p a requested fuel state).2.length =
      (growFuel p a requested fuel state).1 := by
  induction fuel generalizing state with
  | zero => exact initialLength
  | succ fuel ih =>
      simp only [growFuel]
      split
      · exact ih _ (integerNewtonStep_length p a _ _)
      · exact initialLength

theorem growFuel_precision (p : ℕ) [Fact (Nat.Prime p)]
    (a : List ℤ) (requested fuel : ℕ) (state : ℕ × List ℤ)
    (initialCorrect : X ^ state.1 ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p state.2)) :
    X ^ (growFuel p a requested fuel state).1 ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p
          (growFuel p a requested fuel state).2) := by
  induction fuel generalizing state with
  | zero => exact initialCorrect
  | succ fuel ih =>
      simp only [growFuel]
      split
      · apply ih
        rw [integerNewtonStep_denotation]
        exact sourceUpdate_precision_at_most_double
          (fromCoefficients (castCoefficients p a))
          (fromCoefficients (castCoefficients p state.2)) state.1
          (min (2 * state.1) requested) (min_le_left _ _)
          initialCorrect
      · exact initialCorrect

theorem growFuel_reaches_requested (p : ℕ) (a : List ℤ)
    (requested fuel : ℕ) (state : ℕ × List ℤ)
    (positive : 0 < state.1)
    (enough : requested - state.1 ≤ fuel) :
    requested ≤ (growFuel p a requested fuel state).1 := by
  induction fuel generalizing state with
  | zero => simpa [growFuel] using (show requested ≤ state.1 by omega)
  | succ fuel ih =>
      simp only [growFuel]
      split
      · let next := min (2 * state.1) requested
        have nextPositive : 0 < next := by dsimp [next]; omega
        have nextEnough : requested - next ≤ fuel := by
          dsimp [next]
          omega
        exact ih (next, integerNewtonStep p a state.2 next)
          nextPositive nextEnough
      · omega

theorem growFuel_width_nondecreasing (p : ℕ) (a : List ℤ)
    (requested fuel : ℕ) (state : ℕ × List ℤ)
    (positive : 0 < state.1) :
    state.1 ≤ (growFuel p a requested fuel state).1 := by
  induction fuel generalizing state with
  | zero => simp [growFuel]
  | succ fuel ih =>
      simp only [growFuel]
      split
      · let next := min (2 * state.1) requested
        have nextPositive : 0 < next := by dsimp [next]; omega
        have currentLeNext : state.1 ≤ next := by
          dsimp [next]
          omega
        exact currentLeNext.trans
          (ih (next, integerNewtonStep p a state.2 next) nextPositive)
      · exact le_refl _

/-- The hosts retain the full grown cache even when this request returns
    fewer cells. An already long enough cache is left unchanged. -/
def growCache (p : ℕ) (a : List ℤ)
    (requested : ℕ) (cache : List ℤ) : List ℤ :=
  (growFuel p a requested (requested - cache.length)
    (cache.length, cache)).2

theorem growCache_preserves_long_cache (p : ℕ) (a : List ℤ)
    (requested : ℕ) (cache : List ℤ)
    (longEnough : requested ≤ cache.length) :
    growCache p a requested cache = cache := by
  simp [growCache, Nat.sub_eq_zero_of_le longEnough, growFuel]

theorem growCache_length_at_least_requested (p : ℕ) (a : List ℤ)
    (requested : ℕ) (cache : List ℤ)
    (positive : 0 < cache.length) :
    requested ≤ (growCache p a requested cache).length := by
  have retained := growFuel_length p a requested
    (requested - cache.length) (cache.length, cache) rfl
  have reached := growFuel_reaches_requested p a requested
    (requested - cache.length) (cache.length, cache) positive (by omega)
  simpa [growCache] using le_trans reached retained.symm.le

theorem growCache_length_nondecreasing (p : ℕ) (a : List ℤ)
    (requested : ℕ) (cache : List ℤ)
    (positive : 0 < cache.length) :
    cache.length ≤ (growCache p a requested cache).length := by
  have retained := growFuel_length p a requested
    (requested - cache.length) (cache.length, cache) rfl
  have grew := growFuel_width_nondecreasing p a requested
    (requested - cache.length) (cache.length, cache) positive
  simpa [growCache] using le_trans grew retained.symm.le

theorem growCache_correct (p : ℕ) [Fact (Nat.Prime p)]
    (a : List ℤ) (requested : ℕ) (cache : List ℤ)
    (initialCorrect : X ^ cache.length ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p cache)) :
    X ^ (growCache p a requested cache).length ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p
          (growCache p a requested cache)) := by
  have retained := growFuel_length p a requested
    (requested - cache.length) (cache.length, cache) rfl
  have correct := growFuel_precision p a requested
    (requested - cache.length) (cache.length, cache) initialCorrect
  simpa [growCache, retained] using correct

/-- Return the requested prefix without discarding the rest of the cache. -/
def cachedReciprocal (p : ℕ) (a : List ℤ)
    (requested : ℕ) (cache : List ℤ) : List ℤ :=
  (growCache p a requested cache).take requested

theorem cachedReciprocal_length (p : ℕ) (a : List ℤ)
    (requested : ℕ) (cache : List ℤ)
    (positive : 0 < cache.length) :
    (cachedReciprocal p a requested cache).length = requested := by
  have reached := growCache_length_at_least_requested
    p a requested cache positive
  simp [cachedReciprocal, List.length_take, Nat.min_eq_left reached]

theorem cachedReciprocal_correct (p : ℕ) [Fact (Nat.Prime p)]
    (a : List ℤ) (requested : ℕ) (cache : List ℤ)
    (positive : 0 < cache.length)
    (initialCorrect : X ^ cache.length ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p cache)) :
    X ^ requested ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p
          (cachedReciprocal p a requested cache)) := by
  let grown := growCache p a requested cache
  have grownCorrect : X ^ grown.length ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p grown) :=
    growCache_correct p a requested cache initialCorrect
  have reached : requested ≤ grown.length :=
    growCache_length_at_least_requested p a requested cache positive
  change X ^ requested ∣
    1 - fromCoefficients (castCoefficients p a) *
      fromCoefficients (castCoefficients p (grown.take requested))
  rw [castCoefficients_take, take_eq_truncate]
  exact reciprocal_truncate
    (fromCoefficients (castCoefficients p a))
    (fromCoefficients (castCoefficients p grown))
    grown.length requested reached grownCorrect

/-- A sequence of arbitrary short and long requests preserves the cached
    reciprocal invariant; no request discards precision already computed. -/
def growCacheMany (p : ℕ) (a : List ℤ)
    (requests : List ℕ) (initial : List ℤ) : List ℤ :=
  requests.foldl (fun cache requested => growCache p a requested cache) initial

theorem growCacheMany_correct (p : ℕ) [Fact (Nat.Prime p)]
    (a : List ℤ) (requests : List ℕ) (initial : List ℤ)
    (positive : 0 < initial.length)
    (initialCorrect : X ^ initial.length ∣
      1 - fromCoefficients (castCoefficients p a) *
        fromCoefficients (castCoefficients p initial)) :
    0 < (growCacheMany p a requests initial).length ∧
      X ^ (growCacheMany p a requests initial).length ∣
        1 - fromCoefficients (castCoefficients p a) *
          fromCoefficients (castCoefficients p
            (growCacheMany p a requests initial)) := by
  induction requests generalizing initial with
  | nil => exact ⟨positive, initialCorrect⟩
  | cons requested rest ih =>
      have grew : 0 < (growCache p a requested initial).length := by
        have monotone := growCache_length_nondecreasing
          p a requested initial positive
        omega
      have correct := growCache_correct p a requested initial initialCorrect
      simpa [growCacheMany, List.foldl_cons] using
        ih (growCache p a requested initial) grew correct

/-- Any previously certified reciprocal cache can be reused or extended
    for the next fast-reduction request. The early-stopping branch handles a
    shorter request, while the Newton branch handles a longer one. -/
theorem cached_integer_fast_reduction_eq_remainder
    (p : ℕ) [Fact (Nat.Prime p)]
    (modulus : Polynomial (ZMod p))
    (modulusValues values cache : List ℤ) (width : ℕ)
    (positive : 0 < width) (monic : modulus.Monic)
    (modulusLength : modulusValues.length = modulus.natDegree + 1)
    (modulusDenotation :
      fromCoefficients (castCoefficients p modulusValues) = modulus)
    (sourceLength : values.length = modulus.natDegree + width)
    (cacheNonempty : 0 < cache.length)
    (cacheCorrect : X ^ cache.length ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p cache)) :
    let reversedModulus := modulusValues.reverse
    let inverse := cachedReciprocal p reversedModulus width cache
    let reversedHigh := (values.rtake width).reverse
    let reversedProduct := Cryptopals.SchoofKaratsuba.karatsuba
      reversedHigh inverse
    let reversedQuotient := paddedTake width reversedProduct
    fromCoefficients (castCoefficients p values) -
      modulus * fromCoefficients
        (castCoefficients p reversedQuotient.reverse) =
      fromCoefficients (castCoefficients p values) %ₘ modulus := by
  let reversedModulus := modulusValues.reverse
  let inverse := cachedReciprocal p reversedModulus width cache
  have modulusNonempty : 0 < modulusValues.length := by omega
  have reversedDenotation :
      fromCoefficients (castCoefficients p reversedModulus) =
        modulus.reflect modulus.natDegree := by
    dsimp [reversedModulus]
    rw [cast_reverse,
      reverse_eq_reflect (castCoefficients p modulusValues)
        (by rw [castCoefficients_length]; exact modulusNonempty),
      castCoefficients_length, modulusLength,
      Nat.add_sub_cancel_right, modulusDenotation]
  have cacheCorrect' : X ^ cache.length ∣
      1 - fromCoefficients (castCoefficients p reversedModulus) *
        fromCoefficients (castCoefficients p cache) := by
    rw [reversedDenotation]
    exact cacheCorrect
  have inverseCorrect : X ^ width ∣
      1 - modulus.reflect modulus.natDegree *
        fromCoefficients (castCoefficients p inverse) := by
    rw [← reversedDenotation]
    exact cachedReciprocal_correct p reversedModulus width cache
      cacheNonempty cacheCorrect'
  exact integer_fast_reduction_eq_remainder p modulus values inverse
    width positive monic sourceLength inverseCorrect

end Cryptopals.SchoofNewtonCache
