import DdfCachedArithmetic63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped cached DDF state updates. The unit branch keeps the
current polynomial and cache; the nonunit branch performs the exact
division and reduces the cache modulo the new polynomial. Proof fields
derive the classical invariant from those actual computed values. -/
namespace Cryptopals.DdfCachedState63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordFrobenius PolynomialWordCanonical DdfCachedArithmetic63

abbrev Word := GF128Bit.Word

theorem division_congruent (value left right : List Word)
    (leftNonempty : trimWords left ≠ []) (rightNonempty : trimWords right ≠ [])
    (same : left = right) : divideWords value left leftNonempty = divideWords value right rightNonempty := by
  cases same
  rfl

structure State where
  algebra : DDFState
  canonical : trimWords algebra.current = algebra.current
  cached : List Word
  law : CacheLaw algebra.current algebra.degree cached

def layer (state : State) : List Word :=
  bucket state.algebra.current state.algebra.currentNonempty state.cached

theorem layer_eq (state : State) : layer state = ddfBucket state.algebra :=
  cached_bucket_eq state.algebra.current state.algebra.currentNonempty
    state.algebra.degree state.algebra.degreePositive state.cached state.law

theorem layer_nonempty (state : State) : trimWords (layer state) ≠ [] := by
  rw [layer_eq]
  exact degreeBucketWords_nonempty state.algebra.current state.algebra.currentNonempty state.algebra.degree

def nextCurrent (state : State) : List Word :=
  if layer state = [1] then state.algebra.current
  else (divideWords state.algebra.current (layer state) (layer_nonempty state)).1

theorem nextCurrent_eq (state : State) : nextCurrent state = (ddfStep state.algebra).current := by
  unfold nextCurrent
  split
  · rename_i unit
    have division : (ddfStep state.algebra).current = state.algebra.current := by
      change (divideWords state.algebra.current (ddfBucket state.algebra) _).1 = state.algebra.current
      have divisor : ddfBucket state.algebra = [1] := (layer_eq state).symm.trans unit
      have same := division_congruent state.algebra.current (ddfBucket state.algebra) [1]
        (degreeBucketWords_nonempty state.algebra.current state.algebra.currentNonempty state.algebra.degree)
        (by decide +kernel) divisor
      exact (congrArg Prod.fst same).trans (divide_unit state.algebra.current state.canonical)
    exact division.symm
  · change (divideWords state.algebra.current (layer state) _).1 =
      (divideWords state.algebra.current (ddfBucket state.algebra) _).1
    exact congrArg Prod.fst (division_congruent state.algebra.current (layer state) (ddfBucket state.algebra)
      (layer_nonempty state)
      (degreeBucketWords_nonempty state.algebra.current state.algebra.currentNonempty state.algebra.degree)
      (layer_eq state))

theorem nextCurrent_nonempty (state : State) : trimWords (nextCurrent state) ≠ [] := by
  rw [nextCurrent_eq]
  exact (ddfStep state.algebra).currentNonempty

theorem nextCurrent_canonical (state : State) : trimWords (nextCurrent state) = nextCurrent state := by
  rw [nextCurrent_eq]
  exact (divideWords_canonical state.algebra.current (ddfBucket state.algebra)
    (degreeBucketWords_nonempty state.algebra.current state.algebra.currentNonempty state.algebra.degree)).1

theorem nextCurrent_divides (state : State) : denote (nextCurrent state) ∣ denote state.algebra.current := by
  rw [nextCurrent_eq]
  refine ⟨denote (ddfBucket state.algebra), ?_⟩
  rw [← ddfStep_reconstruction]
  ring

def nextBase (state : State) : DDFState where
  current := nextCurrent state
  degree := state.algebra.degree + 1
  currentNonempty := nextCurrent_nonempty state
  currentMonic := by rw [nextCurrent_eq]; exact (ddfStep state.algebra).currentMonic
  currentSquarefree := by rw [nextCurrent_eq]; exact (ddfStep state.algebra).currentSquarefree
  degreePositive := by have := state.algebra.degreePositive; omega
  minimumDegree := by
    rw [nextCurrent_eq]
    exact (ddfStep state.algebra).minimumDegree

theorem algebra_ext (left right : DDFState) (current : left.current = right.current)
    (degree : left.degree = right.degree) : left = right := by
  cases left
  cases right
  cases current
  cases degree
  rfl

theorem nextBase_eq (state : State) : nextBase state = ddfStep state.algebra :=
  algebra_ext _ _ (nextCurrent_eq state) rfl

def nextCached (state : State) : List Word :=
  let updated := advance state.algebra.current state.algebra.currentNonempty state.cached
  if layer state = [1] then updated
  else remainder (nextCurrent state) updated (nextCurrent_nonempty state)

theorem nextCached_law (state : State) :
    CacheLaw (nextCurrent state) (state.algebra.degree + 1) (nextCached state) := by
  have updated := advance_cache state.algebra.current state.algebra.currentNonempty
    state.algebra.degree state.algebra.degreePositive state.cached state.law
  unfold nextCached
  split
  · rename_i unit
    have kept : nextCurrent state = state.algebra.current := by simp only [nextCurrent, unit, ite_true]
    rw [kept]
    exact updated
  · apply reduce_cache state.algebra.current (nextCurrent state)
      (advance state.algebra.current state.algebra.currentNonempty state.cached)
      (nextCurrent_nonempty state) state.algebra.degree (nextCurrent_divides state)
    simpa only [CacheLaw, CacheLawN, Nat.add_sub_cancel] using updated

def step (state : State) : State where
  algebra := nextBase state
  canonical := nextCurrent_canonical state
  cached := nextCached state
  law := nextCached_law state

theorem step_algebra (state : State) : (step state).algebra = ddfStep state.algebra :=
  nextBase_eq state

theorem step_reconstruction (state : State) :
    denote (layer state) * denote (step state).algebra.current = denote state.algebra.current := by
  rw [layer_eq, step_algebra]
  exact ddfStep_reconstruction state.algebra

def initial (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (squarefree : Squarefree (denote value))
    (canonical : trimWords value = value) : State where
  algebra := ddfInitial value nonempty monic squarefree
  canonical := canonical
  cached := remainder value [0, 1] nonempty
  law := initial_cache value nonempty

theorem initial_current (value : List Word) (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic) (squarefree : Squarefree (denote value))
    (canonical : trimWords value = value) :
    (initial value nonempty monic squarefree canonical).algebra.current = value := rfl

end Cryptopals.DdfCachedState63
