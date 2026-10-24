import TrialPrimeDivisors63
import DdfCachedArithmetic63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The actual cached Frobenius states in the source Rabin irreducibility
test. Canonical reduced representatives make the final list equality exact. -/
namespace Cryptopals.RabinCached63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordFrobenius
open PolynomialWordCanonical DdfCachedArithmetic63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

structure State (modulus : List Word) (nonempty : trimWords modulus ≠ []) where
  index : Nat
  cached : List Word
  canonical : trimWords cached = cached
  reduced : (denote cached).degree < (denote modulus).degree
  law : denote modulus ∣ denote cached - X ^ ((2 ^ 128) ^ index)

def initial (modulus : List Word) (nonempty : trimWords modulus ≠ []) : State modulus nonempty where
  index := 0
  cached := remainder modulus [0, 1] nonempty
  canonical := (divideWords_canonical [0, 1] modulus nonempty).2
  reduced := divideWords_degree_lt [0, 1] modulus nonempty
  law := by simpa only [pow_zero, pow_one, denote_XWords] using remainder_congruent modulus [0, 1] nonempty

theorem initial_index (modulus : List Word) (nonempty : trimWords modulus ≠ []) : (initial modulus nonempty).index = 0 := rfl

theorem square_iter_canonical (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (steps : Nat) (value : List Word) (canonical : trimWords value = value) :
    trimWords (squareModIter modulus nonempty steps value) = squareModIter modulus nonempty steps value := by
  cases steps with
  | zero => exact canonical
  | succ steps => exact (divideWords_canonical _ modulus nonempty).2

theorem square_iter_reduced (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (steps : Nat) (value : List Word) (positive : 0 < steps) :
    (denote (squareModIter modulus nonempty steps value)).degree < (denote modulus).degree := by
  cases steps with
  | zero => omega
  | succ steps => exact divideWords_degree_lt _ modulus nonempty

def step {modulus : List Word} {nonempty : trimWords modulus ≠ []} (state : State modulus nonempty) : State modulus nonempty where
  index := state.index + 1
  cached := advance modulus nonempty state.cached
  canonical := by
    change trimWords (advanceN modulus nonempty 128 state.cached) = advanceN modulus nonempty 128 state.cached
    rw [advanceN]
    exact square_iter_canonical modulus nonempty 128 state.cached state.canonical
  reduced := by
    change (denote (advanceN modulus nonempty 128 state.cached)).degree < (denote modulus).degree
    rw [advanceN]
    exact square_iter_reduced modulus nonempty 128 state.cached (by decide)
  law := by
    have old : CacheLaw modulus (state.index + 1) state.cached := by
      simpa only [CacheLaw, CacheLawN, Nat.add_sub_cancel] using state.law
    have next := advance_cache modulus nonempty (state.index + 1) (Nat.zero_lt_succ _) state.cached old
    simpa only [CacheLaw, CacheLawN, Nat.add_sub_cancel] using next

theorem step_index {modulus : List Word} {nonempty : trimWords modulus ≠ []} (state : State modulus nonempty) :
    (step state).index = state.index + 1 := rfl

def witness {modulus : List Word} {nonempty : trimWords modulus ≠ []} (state : State modulus nonempty) : List Word :=
  monicGcdWords modulus (addWords state.cached (initial modulus nonempty).cached)

theorem witness_eq_fresh {modulus : List Word} {nonempty : trimWords modulus ≠ []} (state : State modulus nonempty) :
    witness state = degreeBucketWords modulus nonempty state.index := by
  apply monic_gcd_words_congruent modulus _ _ nonempty
  have current := state.law
  have fresh := frobeniusModWords_congruent modulus nonempty state.index
  have start := (initial modulus nonempty).law
  rw [initial_index, pow_zero, pow_one] at start
  have difference := dvd_add (dvd_sub current fresh) start
  change denote modulus ∣ denote (addWords state.cached (initial modulus nonempty).cached) -
    denote (frobeniusDifferenceWords modulus nonempty state.index)
  simp only [frobeniusDifferenceWords, denote_addWords, denote_XWords]
  convert difference using 1
  ring

theorem reduced_unique (modulus left right : List Word) (leftCanonical : trimWords left = left)
    (rightCanonical : trimWords right = right) (leftReduced : (denote left).degree < (denote modulus).degree)
    (rightReduced : (denote right).degree < (denote modulus).degree)
    (congruent : denote modulus ∣ denote left - denote right) : left = right := by
  have zero := Polynomial.eq_zero_of_dvd_of_degree_lt congruent
    ((Polynomial.degree_sub_le _ _).trans_lt (max_lt leftReduced rightReduced))
  exact canonical_injective left right leftCanonical rightCanonical (sub_eq_zero.mp zero)

theorem final_eq_iff {modulus : List Word} {nonempty : trimWords modulus ≠ []} (state : State modulus nonempty) :
    state.cached = (initial modulus nonempty).cached ↔ denote modulus ∣ X ^ ((2 ^ 128) ^ state.index) - X := by
  have start := (initial modulus nonempty).law
  rw [initial_index, pow_zero, pow_one] at start
  constructor
  · intro same
    have current := state.law
    rw [same] at current
    convert dvd_sub start current using 1
    ring
  · intro expected
    apply reduced_unique modulus _ _ state.canonical (initial modulus nonempty).canonical state.reduced (initial modulus nonempty).reduced
    convert dvd_sub (dvd_add state.law expected) start using 1
    ring

theorem witness_unit_of_irreducible {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : State modulus nonempty) (irreducible : Irreducible (denote modulus))
    (positive : 0 < state.index) (smaller : state.index < (denote modulus).natDegree) : witness state = [1] := by
  rw [witness_eq_fresh]
  let value := degreeBucketWords modulus nonempty state.index
  have canonical := monicGcdWords_canonical modulus (frobeniusDifferenceWords modulus nonempty state.index)
  have monic := monicGcdWords_is_monic modulus (frobeniusDifferenceWords modulus nonempty state.index)
    (monicGcdWords_nonempty_of_left _ _ nonempty)
  by_contra nonunit
  have positiveDegree := (monic_nonunit_iff_degree value canonical monic).mp nonunit
  obtain ⟨factor, factorIrreducible, divides⟩ := WfDvdMonoid.exists_irreducible_factor
    (Polynomial.not_isUnit_of_natDegree_pos _ positiveDegree) monic.ne_zero
  have contract := (irreducible_divides_degreeBucketWords_iff modulus nonempty state.index factor factorIrreducible).mp divides
  have sameDegree := natDegree_eq_of_degree_eq (degree_eq_degree_of_associated (factorIrreducible.associated_of_dvd irreducible contract.1))
  have indexDivides : (denote modulus).natDegree ∣ state.index := by simpa only [sameDegree] using contract.2
  exact Nat.not_lt_of_ge (Nat.le_of_dvd positive indexDivides) smaller

theorem fresh_unit_of_irreducible (modulus : List Word) (nonempty : trimWords modulus ≠ [])
    (irreducible : Irreducible (denote modulus)) (index : Nat) (positive : 0 < index)
    (smaller : index < (denote modulus).natDegree) : degreeBucketWords modulus nonempty index = [1] := by
  let state : State modulus nonempty := {
    index := index
    cached := frobeniusModWords modulus nonempty index
    canonical := square_iter_canonical _ _ _ _ (by decide +kernel)
    reduced := square_iter_reduced _ _ _ _ (by omega)
    law := frobeniusModWords_congruent modulus nonempty index }
  have result := witness_unit_of_irreducible state irreducible positive smaller
  rw [witness_eq_fresh] at result
  exact result

end Cryptopals.RabinCached63
