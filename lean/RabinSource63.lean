import RabinCached63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The source's cached Rabin loop and manual degree factorization. Every
screen uses the actual word gcd, and the final reduced coefficient lists
are compared exactly. No primality or polynomial library is called. -/
namespace Cryptopals.RabinSource63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordFrobenius
open PolynomialWordCanonical RabinCached63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

def run {modulus : List Word} {nonempty : trimWords modulus ≠ []} : Nat → State modulus nonempty → List Nat → Bool
  | 0, state, _ => decide (state.cached = (initial modulus nonempty).cached)
  | rounds + 1, state, targets =>
      let next := step state
      if next.index ∈ targets ∧ witness next ≠ [1] then false else run rounds next targets

theorem run_succ_iff {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : State modulus nonempty) (targets : List Nat) :
    run (rounds + 1) state targets = true ↔
      ((step state).index ∈ targets → witness (step state) = [1]) ∧ run rounds (step state) targets = true := by
  rw [run]
  split
  · rename_i rejected
    constructor
    · intro impossible; cases impossible
    · rintro ⟨accepted, _⟩
      exact False.elim (rejected.2 (accepted rejected.1))
  · rename_i accepted
    constructor
    · intro tail
      exact ⟨fun member => by by_contra nonunit; exact accepted ⟨member, nonunit⟩, tail⟩
    · exact And.right

def Controls (modulus : List Word) (nonempty : trimWords modulus ≠ []) (index rounds : Nat) (targets : List Nat) : Prop :=
  ∀ test, index < test → test ≤ index + rounds → test ∈ targets → degreeBucketWords modulus nonempty test = [1]

theorem run_spec {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : State modulus nonempty) (targets : List Nat) :
    run rounds state targets = true ↔
      denote modulus ∣ X ^ ((2 ^ 128) ^ (state.index + rounds)) - X ∧ Controls modulus nonempty state.index rounds targets := by
  induction rounds generalizing state with
  | zero =>
    simp only [run, decide_eq_true_eq, final_eq_iff, Nat.add_zero]
    constructor
    · intro final; exact ⟨final, by intro test positive bound _; omega⟩
    · exact And.left
  | succ rounds ih =>
    rw [run_succ_iff, ih, witness_eq_fresh, step_index]
    have endIndex : state.index + 1 + rounds = state.index + (rounds + 1) := by omega
    rw [endIndex]
    constructor
    · rintro ⟨head, final, tail⟩
      refine ⟨final, ?_⟩
      intro test positive bound member
      by_cases first : test = state.index + 1
      · subst test; exact head member
      · exact tail test (by omega) (by omega) member
    · rintro ⟨final, allTests⟩
      exact ⟨fun member => allTests _ (by omega) (by omega) member, final,
        fun test positive bound member => allTests test (by omega) (by omega) member⟩

def degree (input : SquareFreeSource63.Input) : Nat := input.value.length - 1

theorem degree_eq (input : SquareFreeSource63.Input) : degree input = (denote input.value).natDegree := by
  have length := canonical_length_eq_degree_add_one input.value input.nonempty
  rw [input.canonical] at length
  unfold degree
  omega

def targets (input : SquareFreeSource63.Input) (positive : 0 < degree input) : List Nat :=
  (TrialPrimeDivisors63.primes (degree input) positive).map fun prime => degree input / prime

theorem targets_strict (input : SquareFreeSource63.Input) (positive : 0 < degree input) (test : Nat)
    (member : test ∈ targets input positive) : test < degree input := by
  obtain ⟨prime, primeMember, rfl⟩ := List.mem_map.mp member
  have pp := TrialPrimeDivisors63.primes_are_prime _ positive prime primeMember
  exact Nat.div_lt_self positive pp.one_lt

theorem targets_cover (input : SquareFreeSource63.Input) (positive : 0 < degree input)
    (prime : Nat) (pp : Nat.Prime prime) (divides : prime ∣ degree input) : degree input / prime ∈ targets input positive :=
  List.mem_map.mpr ⟨prime, (TrialPrimeDivisors63.primes_complete _ positive prime).mpr ⟨pp, divides⟩, rfl⟩

def isIrreducible (input : SquareFreeSource63.Input) : Bool :=
  if positive : 0 < degree input then run (degree input) (initial input.value input.nonempty) (targets input positive) else false

theorem irreducible_accepts (input : SquareFreeSource63.Input) (irreducible : Irreducible (denote input.value)) : isIrreducible input = true := by
  have positive : 0 < degree input := by rw [degree_eq]; exact irreducible.natDegree_pos
  rw [isIrreducible]
  split
  · apply (run_spec (degree input) (initial input.value input.nonempty) (targets input positive)).mpr
    rw [initial_index, Nat.zero_add]
    constructor
    · let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField GF128Rabin.wordToField_bijective.2
      rw [← GF128Rabin.gcm_field_cardinality]
      exact (irreducible.natDegree_dvd_iff_dvd_X_pow_card_pow_sub_X).mp (by rw [degree_eq])
    · intro test testPositive _ member
      apply fresh_unit_of_irreducible input.value input.nonempty irreducible test testPositive
      rw [← degree_eq]
      exact targets_strict input positive test member
  · contradiction

theorem proper_divisor_has_prime_quotient (part total : Nat) (smaller : part < total) (divides : part ∣ total) :
    ∃ prime, Nat.Prime prime ∧ prime ∣ total ∧ part ∣ total / prime := by
  obtain ⟨quotient, identity⟩ := divides
  have large : 1 < quotient := by nlinarith
  obtain ⟨prime, pp, primeDivides⟩ := Nat.exists_prime_and_dvd (by omega : quotient ≠ 1)
  refine ⟨prime, pp, primeDivides.trans (by rw [identity]; exact dvd_mul_left _ _), ?_⟩
  obtain ⟨rest, quotientEq⟩ := primeDivides
  have ordered : total = (part * rest) * prime := by rw [identity, quotientEq]; ring
  rw [ordered, Nat.mul_div_cancel _ pp.pos]
  exact dvd_mul_right _ _

theorem accepted_irreducible (input : SquareFreeSource63.Input) (accepted : isIrreducible input = true) : Irreducible (denote input.value) := by
  rw [isIrreducible] at accepted
  split at accepted
  · rename_i positive
    have spec := (run_spec (degree input) (initial input.value input.nonempty) (targets input positive)).mp accepted
    rw [initial_index, Nat.zero_add] at spec
    have positiveDegree : 0 < (denote input.value).natDegree := by rw [← degree_eq]; exact positive
    apply (Polynomial.irreducible_iff_lt_natDegree_lt input.monic.ne_zero
      (Polynomial.not_isUnit_of_natDegree_pos _ positiveDegree)).mpr
    intro divisor divisorMonic degreeRange divides
    have range := Finset.mem_Ioc.mp degreeRange
    obtain ⟨factor, factorIrreducible, factorDivides⟩ := WfDvdMonoid.exists_irreducible_factor
      (Polynomial.not_isUnit_of_natDegree_pos _ range.1) divisorMonic.ne_zero
    have factorDividesInput := factorDivides.trans divides
    have factorBound := Polynomial.natDegree_le_of_dvd factorDivides divisorMonic.ne_zero
    have smaller : factor.natDegree < degree input := by rw [degree_eq]; omega
    let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField GF128Rabin.wordToField_bijective.2
    have fieldDivides : factor ∣ X ^ (Nat.card Field ^ degree input) - X := by
      rw [GF128Rabin.gcm_field_cardinality]
      exact factorDividesInput.trans spec.1
    have degreeDivides := factorIrreducible.natDegree_dvd_of_dvd_X_pow_card_pow_sub_X fieldDivides
    obtain ⟨prime, pp, primeDivides, quotientDivides⟩ := proper_divisor_has_prime_quotient
      factor.natDegree (degree input) smaller degreeDivides
    have quotientPositive := Nat.div_pos (Nat.le_of_dvd positive primeDivides) pp.pos
    have quotientBound := Nat.div_le_self (degree input) prime
    have unit := spec.2 (degree input / prime) quotientPositive (by simpa only [Nat.zero_add] using quotientBound)
      (targets_cover input positive prime pp primeDivides)
    have factorGcd := (irreducible_divides_degreeBucketWords_iff input.value input.nonempty _ factor factorIrreducible).mpr
      ⟨factorDividesInput, quotientDivides⟩
    rw [unit, denote_one] at factorGcd
    exact factorIrreducible.not_isUnit (isUnit_of_dvd_one factorGcd)
  · cases accepted

theorem irreducible_iff (input : SquareFreeSource63.Input) : isIrreducible input = true ↔ Irreducible (denote input.value) :=
  ⟨accepted_irreducible input, irreducible_accepts input⟩

structure Counted where
  accepted : Bool
  rounds : Nat
  gcds : Nat

def counted {modulus : List Word} {nonempty : trimWords modulus ≠ []} : Nat → State modulus nonempty → List Nat → Counted
  | 0, state, _ => ⟨decide (state.cached = (initial modulus nonempty).cached), 0, 0⟩
  | rounds + 1, state, targets =>
      let next := step state
      let gcds := if next.index ∈ targets then 1 else 0
      if next.index ∈ targets ∧ witness next ≠ [1] then ⟨false, 1, gcds⟩
      else let tail := counted rounds next targets; ⟨tail.accepted, tail.rounds + 1, tail.gcds + gcds⟩

theorem counted_refines {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : State modulus nonempty) (targets : List Nat) :
    (counted rounds state targets).accepted = run rounds state targets := by
  induction rounds generalizing state with
  | zero => rfl
  | succ rounds ih =>
    rw [counted, run]
    split
    · rfl
    · exact ih _

theorem counted_work {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : State modulus nonempty) (targets : List Nat) :
    (counted rounds state targets).gcds ≤ (counted rounds state targets).rounds ∧
      (counted rounds state targets).rounds ≤ rounds := by
  induction rounds generalizing state with
  | zero => simp only [counted, le_refl, and_self]
  | succ rounds ih =>
    have tail := ih (step state)
    rw [counted]
    dsimp only []
    split
    · split <;> dsimp only [] <;> constructor <;> omega
    · split <;> dsimp only [] <;> constructor <;> omega

theorem counted_squarings {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : State modulus nonempty) (targets : List Nat) :
    128 * (counted rounds state targets).rounds ≤ 128 * rounds :=
  Nat.mul_le_mul_left 128 (counted_work rounds state targets).2

end Cryptopals.RabinSource63
