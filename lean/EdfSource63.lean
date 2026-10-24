import EdfFastPrefix63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped EDF control: dimensions, degree base case, the separate
linear scan, eight guarded cubic attempts, complete trace fallback and
well-founded exact left-then-right recursion. All selection is computed. -/
namespace Cryptopals.EdfSource63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordTrace GF128WordEDF
open EdfProperGcd63
open UniqueFactorizationMonoid

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

def size (state : EDFBucket) : Nat := state.value.length - 1

theorem size_eq_degree (state : EDFBucket) : size state = (denote state.value).natDegree := by
  have length := canonical_length_eq_degree_add_one state.value state.nonempty
  rw [state.canonical] at length
  unfold size
  omega

theorem degree_count (state : EDFBucket) :
    (denote state.value).natDegree = (normalizedFactors (denote state.value)).card * state.degree := by
  classical
  have degrees : ∀ factor ∈ normalizedFactors (denote state.value), factor.natDegree = state.degree :=
    fun factor member => state.irreducibleDegree factor (irreducible_of_normalized_factor factor member)
      (dvd_of_mem_normalizedFactors member)
  have equality := natDegree_eq_of_degree_eq (degree_eq_degree_of_associated (prod_normalizedFactors state.monic.ne_zero))
  rw [natDegree_multiset_prod _ (zero_notMem_normalizedFactors _), Multiset.map_congr rfl degrees] at equality
  simpa only [Multiset.map_const', Multiset.sum_replicate, smul_eq_mul] using equality.symm

def Dimensions (state : EDFBucket) : Prop :=
  0 < state.degree ∧ state.degree ≤ (denote state.value).natDegree ∧ (denote state.value).natDegree % state.degree = 0

theorem dimensions_pass (state : EDFBucket) : Dimensions state := by
  have divisor : state.degree ∣ (denote state.value).natDegree := by
    rw [degree_count]
    exact dvd_mul_left _ _
  exact ⟨state.degreePositive, Nat.le_of_dvd state.positiveDegree divisor, Nat.mod_eq_zero_of_dvd divisor⟩

def fallbackSeed (state : EDFBucket) (pair : Nat × Fin 128) : List Word :=
  traceModWords state.value (basisMonomialWords pair.1 pair.2) state.nonempty (128 * state.degree)

theorem fallback_proper (state : EDFBucket) (pair : Nat × Fin 128)
    (found : firstProperTraceSplit state.value state.nonempty state.degree = some pair) :
    Proper state (fallbackSeed state pair) := by
  apply (proper_iff_degree state _).mpr
  exact (firstProperTraceSplit_sound state.value state.nonempty state.degree pair.1 pair.2 found).2

def selectSeed (state : EDFBucket) : Option (List Word) :=
  if size state = state.degree then none
  else if state.degree = 1 then (EdfLinearScan63.firstSeed state).map (EdfLinearScan63.traceSeed state)
  else match (EdfFastPrefix63.runPrefix state).selected with
    | some seed => some seed
    | none => (firstProperTraceSplit state.value state.nonempty state.degree).map (fallbackSeed state)

theorem select_sound (state : EDFBucket) (seed : List Word) (found : selectSeed state = some seed) :
    Proper state seed := by
  simp only [selectSeed, size_eq_degree] at found
  split at found
  · cases found
  · split at found
    · cases linearFound : EdfLinearScan63.firstSeed state with
      | none => simp only [linearFound, Option.map_none] at found; cases found
      | some rawSeed =>
          simp only [linearFound, Option.map_some] at found
          cases found
          exact (EdfLinearScan63.first_seed_sound state rawSeed linearFound).2
    · split at found
      · rename_i first prefixFound
        cases found
        exact EdfFastPrefix63.prefix_sound state seed prefixFound
      · rename_i prefixExhausted
        cases fallbackFound : firstProperTraceSplit state.value state.nonempty state.degree with
        | none => simp only [fallbackFound, Option.map_none] at found; cases found
        | some pair =>
          simp only [fallbackFound, Option.map_some] at found
          cases found
          exact fallback_proper state pair fallbackFound

theorem select_none_iff (state : EDFBucket) :
    selectSeed state = none ↔ (denote state.value).natDegree = state.degree := by
  constructor
  · intro exhausted
    by_contra notBase
    have reducible : ¬Irreducible (denote state.value) := by
      intro irreducible
      exact notBase (state.irreducibleDegree _ irreducible dvd_rfl)
    simp only [selectSeed, size_eq_degree, notBase, ite_false] at exhausted
    split at exhausted
    · rename_i linear
      rw [Option.map_eq_none_iff] at exhausted
      exact reducible ((EdfLinearScan63.first_seed_none_iff state linear).mp exhausted)
    · cases prefixFound : (EdfFastPrefix63.runPrefix state).selected with
      | some seed => simp only [prefixFound] at exhausted; cases exhausted
      | none =>
          obtain ⟨power, bit, found, _⟩ := state.firstProperTraceSplit_complete reducible
          simp only [prefixFound, found, Option.map_some] at exhausted
          cases exhausted
  · intro base
    simp only [selectSeed, size_eq_degree, base, ite_true]

theorem select_none_iff_irreducible (state : EDFBucket) : selectSeed state = none ↔ Irreducible (denote state.value) := by
  rw [select_none_iff]
  exact ⟨state.irreducible_of_degree_eq, fun irreducible => state.irreducibleDegree _ irreducible dvd_rfl⟩

structure Result where
  leaves : List EDFBucket
  splits : Nat

def run (state : EDFBucket) : Result :=
  match found : selectSeed state with
  | none => ⟨[state], 0⟩
  | some seed =>
      let children := construct state seed (select_sound state seed found)
      let left := run children.left
      let right := run children.right
      ⟨left.leaves ++ right.leaves, left.splits + right.splits + 1⟩
  termination_by (denote state.value).natDegree
  decreasing_by
    · exact (construct state seed (select_sound state seed found)).left_strict
    · exact (construct state seed (select_sound state seed found)).right_strict

theorem run_product (state : EDFBucket) : bucketProduct (run state).leaves = denote state.value := by
  rw [run]
  split
  · simp only [bucketProduct, mul_one]
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    rw [bucketProduct_append, run_product children.left, run_product children.right]
    exact children.product
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem run_irreducible (state : EDFBucket) :
    ∀ leaf ∈ (run state).leaves, Irreducible (denote leaf.value) := by
  rw [run]
  split
  · rename_i exhausted
    intro leaf member
    have same := List.mem_singleton.mp member
    subst leaf
    exact (select_none_iff_irreducible state).mp exhausted
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    intro leaf member
    rcases List.mem_append.mp member with inLeft | inRight
    · exact run_irreducible children.left leaf inLeft
    · exact run_irreducible children.right leaf inRight
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem run_degree_labels (state : EDFBucket) : ∀ leaf ∈ (run state).leaves, leaf.degree = state.degree := by
  rw [run]
  split
  · intro leaf member
    have same := List.mem_singleton.mp member
    subst leaf
    rfl
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    intro leaf member
    rcases List.mem_append.mp member with inLeft | inRight
    · exact run_degree_labels children.left leaf inLeft
    · exact run_degree_labels children.right leaf inRight
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem run_leaf_count (state : EDFBucket) : (run state).leaves.length * state.degree = (denote state.value).natDegree := by
  rw [run]
  split
  · rename_i exhausted
    simpa only [List.length_singleton, one_mul] using ((select_none_iff state).mp exhausted).symm
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    have left := run_leaf_count children.left
    have right := run_leaf_count children.right
    have degrees := children.degree_sum
    change _ * state.degree = _ at left right
    change ((run children.left).leaves ++ (run children.right).leaves).length * state.degree = _
    rw [List.length_append, add_mul]
    omega
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem run_split_count (state : EDFBucket) : (run state).splits + 1 = (run state).leaves.length := by
  rw [run]
  split
  · rfl
  · rename_i seed found
    let children := construct state seed (select_sound state seed found)
    have left := run_split_count children.left
    have right := run_split_count children.right
    change (run children.left).splits + (run children.right).splits + 1 + 1 =
      ((run children.left).leaves ++ (run children.right).leaves).length
    rw [List.length_append]
    omega
  termination_by (denote state.value).natDegree
  decreasing_by
    all_goals first | exact children.left_strict | exact children.right_strict

theorem run_split_bound (state : EDFBucket) : (run state).splits < (denote state.value).natDegree := by
  have count := run_leaf_count state
  have splits := run_split_count state
  have positive := state.degreePositive
  have leavesBound : (run state).leaves.length ≤ (denote state.value).natDegree := by nlinarith
  omega

def dimensionsCheck (value : List Word) (degree : Nat) : Bool :=
  decide (0 < degree ∧ degree ≤ value.length - 1 ∧ (value.length - 1) % degree = 0)

theorem dimensions_check_exact (value : List Word) (degree : Nat) : dimensionsCheck value degree = true ↔
    0 < degree ∧ degree ≤ value.length - 1 ∧ (value.length - 1) % degree = 0 := by
  simp only [dimensionsCheck, decide_eq_true_eq]

theorem dimensions_check_pass (state : EDFBucket) : dimensionsCheck state.value state.degree = true := by
  apply (dimensions_check_exact state.value state.degree).mpr
  simpa only [Dimensions, ← size_eq_degree, size] using dimensions_pass state

def checkedRun (state : EDFBucket) : Option Result :=
  if dimensionsCheck state.value state.degree then some (run state) else none

theorem checked_run_accepts (state : EDFBucket) : checkedRun state = some (run state) := by
  simp only [checkedRun, dimensions_check_pass, ite_true]

end Cryptopals.EdfSource63
