import EdfCubicIdentity63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Exact linear-factor seed enumeration: eight mixed seeds, then only
the 128 coefficient-basis multiples of X, in descending bit order. -/
namespace Cryptopals.EdfLinearScan63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordTrace GF128WordEDF
open EdfCubicIdentity63 EdfProperGcd63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

private theorem binary (value : ZMod 2) : value = 0 ∨ value = 1 := by
  fin_cases value
  · exact Or.inl rfl
  · exact Or.inr rfl

def basisSeed (bit : Fin 128) : List Word := basisMonomialWords 1 bit

theorem basis_seed_exact (bit : Fin 128) : basisSeed bit = [0, GF128Trace.wordBasis bit] := rfl

@[irreducible] def seeds : List (List Word) := mixedCounters.map mixedSeed ++ (List.finRange 128).reverse.map basisSeed

theorem seeds_length : seeds.length = 136 := by
  simp only [seeds, List.length_append, List.length_map, mixed_counters_length,
    List.length_reverse, List.length_finRange]

theorem seeds_basis_mem (bit : Fin 128) : basisSeed bit ∈ seeds := by
  simp [seeds]

theorem seeds_mixed_mem (counter : Nat) (membership : counter ∈ mixedCounters) : mixedSeed counter ∈ seeds := by
  rw [seeds]
  exact List.mem_append_left _ (List.mem_map.mpr ⟨counter, membership, rfl⟩)

@[irreducible] def traceSeed (state : EDFBucket) (seed : List Word) : List Word :=
  traceModWords state.value seed state.nonempty 128

@[irreducible] def firstSeed (state : EDFBucket) : Option (List Word) :=
  seeds.find? fun seed => decide (Proper state (traceSeed state seed))

theorem first_seed_sound (state : EDFBucket) (seed : List Word) (found : firstSeed state = some seed) :
    seed ∈ seeds ∧ Proper state (traceSeed state seed) := by
  rw [firstSeed] at found
  exact ⟨List.mem_of_find?_eq_some found, by
    simpa only [decide_eq_true_eq] using List.find?_some found⟩

theorem first_seed_first_match (state : EDFBucket) (seed : List Word) :
    firstSeed state = some seed ↔ Proper state (traceSeed state seed) ∧
      ∃ before after, seeds = before ++ seed :: after ∧
        ∀ earlier ∈ before, ¬Proper state (traceSeed state earlier) := by
  simp only [firstSeed, List.find?_eq_some_iff_append, decide_eq_true_eq,
    Bool.not_eq_eq_eq_not, Bool.not_true, decide_eq_false_iff_not]

theorem proper_of_component_separation (state : EDFBucket) (seed : List Word)
    (retained omitted : Polynomial Field) (retainedIrreducible : Irreducible retained)
    (retainedDivides : retained ∣ denote state.value) (omittedDivides : omitted ∣ denote state.value)
    (retainedSeed : retained ∣ denote seed) (omittedSeed : ¬omitted ∣ denote seed) : Proper state seed := by
  apply (proper_iff_degree state seed).mpr
  have contract := monicGcdWords_universal state.value seed
  have retainedGcd : retained ∣ denote (candidate state seed) := contract.2.2 _ retainedDivides retainedSeed
  have gcdNonzero := ne_zero_of_dvd_ne_zero state.monic.ne_zero contract.1
  constructor
  · exact retainedIrreducible.natDegree_pos.trans_le (Polynomial.natDegree_le_of_dvd retainedGcd gcdNonzero)
  · by_contra notStrict
    have associated := Polynomial.associated_of_dvd_of_natDegree_le contract.1 state.monic.ne_zero
      (Nat.le_of_not_gt notStrict)
    exact omittedSeed ((omittedDivides.trans associated.dvd').trans contract.2.1)

/-- Apply complete component separation to the degree-two product of the
two linear factors. Its only positive power below degree two is X itself.
The resulting coefficient seed separates the same components in any parent. -/
theorem linear_basis_separates (left right : Polynomial Field)
    (leftIrreducible : Irreducible left) (rightIrreducible : Irreducible right)
    (distinct : ¬right ∣ left) (leftDegree : left.natDegree = 1) (rightDegree : right.natDegree = 1) :
    ∃ bit : Fin 128,
      Algebra.trace (ZMod 2) (AdjoinRoot left)
          (aeval (AdjoinRoot.root left) (denote (basisSeed bit))) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (aeval (AdjoinRoot.root right) (denote (basisSeed bit))) := by
  obtain ⟨words, represents⟩ := denote_surjective (left * right)
  have nonzero : denote words ≠ 0 := by rw [represents]; exact mul_ne_zero leftIrreducible.ne_zero rightIrreducible.ne_zero
  have nonempty := trimWords_nonempty_of_denote_nonzero words nonzero
  have totalDegree : (denote words).natDegree = 2 := by
    rw [represents, Polynomial.natDegree_mul leftIrreducible.ne_zero rightIrreducible.ne_zero, leftDegree, rightDegree]
  obtain ⟨power, positive, bound, bit, different⟩ :=
    scanned_basis_monomial_separates_equal_degree_components words nonempty left right
      leftIrreducible rightIrreducible distinct
      (by rw [represents]; exact dvd_mul_right _ _)
      (by rw [represents]; exact dvd_mul_left _ _) (leftDegree.trans rightDegree.symm)
  have powerOne : power = 1 := by rw [totalDegree] at bound; omega
  refine ⟨bit, ?_⟩
  simpa only [basisSeed, denote_basisMonomialWords, map_mul, map_pow, aeval_C, aeval_X, powerOne] using different

theorem linear_basis_proper (state : EDFBucket) (linear : state.degree = 1)
    (reducible : ¬Irreducible (denote state.value)) :
    ∃ bit : Fin 128, Proper state (traceSeed state (basisSeed bit)) := by
  obtain ⟨left, right, leftIrreducible, rightIrreducible, leftDivides, rightDivides, distinct, _⟩ :=
    state.two_distinct_irreducible_factors reducible
  have leftDegree := (state.irreducibleDegree left leftIrreducible leftDivides).trans linear
  have rightDegree := (state.irreducibleDegree right rightIrreducible rightDivides).trans linear
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  obtain ⟨bit, different⟩ := linear_basis_separates left right leftIrreducible rightIrreducible distinct leftDegree rightDegree
  let leftBit := Algebra.trace (ZMod 2) (AdjoinRoot left)
    (aeval (AdjoinRoot.root left) (denote (basisSeed bit)))
  let rightBit := Algebra.trace (ZMod 2) (AdjoinRoot right)
    (aeval (AdjoinRoot.root right) (denote (basisSeed bit)))
  have leftEval : aeval (AdjoinRoot.root left) (denote (traceSeed state (basisSeed bit))) =
      algebraMap (ZMod 2) (AdjoinRoot left) leftBit := by
    simpa only [traceSeed, leftDegree, Nat.mul_one] using
      traceModWords_at_irreducible_factor state.value (basisSeed bit) state.nonempty left leftIrreducible leftDivides
  have rightEval : aeval (AdjoinRoot.root right) (denote (traceSeed state (basisSeed bit))) =
      algebraMap (ZMod 2) (AdjoinRoot right) rightBit := by
    simpa only [traceSeed, rightDegree, Nat.mul_one] using
      traceModWords_at_irreducible_factor state.value (basisSeed bit) state.nonempty right rightIrreducible rightDivides
  have leftBinary := binary leftBit
  have rightBinary := binary rightBit
  have divideLeft : left ∣ denote (traceSeed state (basisSeed bit)) ↔ leftBit = 0 := by
    rw [← AdjoinRoot.mk_eq_zero, ← AdjoinRoot.aeval_eq, leftEval, map_eq_zero]
  have divideRight : right ∣ denote (traceSeed state (basisSeed bit)) ↔ rightBit = 0 := by
    rw [← AdjoinRoot.mk_eq_zero, ← AdjoinRoot.aeval_eq, rightEval, map_eq_zero]
  refine ⟨bit, ?_⟩
  rcases leftBinary with leftZero | leftOne <;> rcases rightBinary with rightZero | rightOne
  · exact False.elim (different (leftZero.trans rightZero.symm))
  · exact proper_of_component_separation state _ left right leftIrreducible leftDivides rightDivides
      (divideLeft.mpr leftZero) (by rw [divideRight, rightOne]; exact one_ne_zero)
  · exact proper_of_component_separation state _ right left rightIrreducible rightDivides leftDivides
      (divideRight.mpr rightZero) (by rw [divideLeft, leftOne]; exact one_ne_zero)
  · exact False.elim (different (leftOne.trans rightOne.symm))

theorem first_seed_complete (state : EDFBucket) (linear : state.degree = 1)
    (reducible : ¬Irreducible (denote state.value)) : ∃ seed, firstSeed state = some seed := by
  obtain ⟨bit, proper⟩ := linear_basis_proper state linear reducible
  cases found : firstSeed state with
  | some seed => exact ⟨seed, rfl⟩
  | none =>
    rw [firstSeed] at found
    have allFail := List.find?_eq_none.mp found
    have fails := allFail (basisSeed bit) (seeds_basis_mem bit)
    have success : decide (Proper state (traceSeed state (basisSeed bit))) = true := decide_eq_true proper
    exact False.elim (fails success)

theorem proper_implies_reducible (state : EDFBucket) (seed : List Word) (proper : Proper state seed) :
    ¬Irreducible (denote state.value) := by
  intro irreducible
  let children := construct state seed proper
  have unit := irreducible.isUnit_or_isUnit children.product.symm
  rcases unit with leftUnit | rightUnit
  · exact Polynomial.not_isUnit_of_natDegree_pos _ children.left.positiveDegree leftUnit
  · exact Polynomial.not_isUnit_of_natDegree_pos _ children.right.positiveDegree rightUnit

theorem first_seed_none_iff (state : EDFBucket) (linear : state.degree = 1) :
    firstSeed state = none ↔ Irreducible (denote state.value) := by
  constructor
  · intro exhausted
    by_contra reducible
    obtain ⟨seed, found⟩ := first_seed_complete state linear reducible
    rw [exhausted] at found
    cases found
  · intro irreducible
    cases found : firstSeed state with
    | none => rfl
    | some seed => exact False.elim (proper_implies_reducible state _ (first_seed_sound state seed found).2 irreducible)

def countedScan (state : EDFBucket) : List (List Word) → Nat × Option (List Word)
  | [] => (0, none)
  | seed :: rest =>
      if Proper state (traceSeed state seed) then (1, some seed)
      else let result := countedScan state rest; (result.1 + 1, result.2)

theorem counted_scan_refines (state : EDFBucket) (remaining : List (List Word)) :
    (countedScan state remaining).2 = remaining.find? (fun seed => decide (Proper state (traceSeed state seed))) := by
  induction remaining with
  | nil => rfl
  | cons seed rest ih =>
    simp only [countedScan, List.find?_cons]
    split <;> simp_all

theorem counted_scan_bound (state : EDFBucket) (remaining : List (List Word)) :
    (countedScan state remaining).1 ≤ remaining.length := by
  induction remaining with
  | nil => exact Nat.le_refl 0
  | cons seed rest ih =>
    simp only [countedScan, List.length_cons]
    split <;> simp_all

theorem linear_scan_work (state : EDFBucket) : (countedScan state seeds).1 ≤ 136 := by
  simpa only [seeds_length] using counted_scan_bound state seeds

theorem linear_scan_exact (state : EDFBucket) : (countedScan state seeds).2 = firstSeed state :=
  by simpa only [firstSeed] using counted_scan_refines state seeds

end Cryptopals.EdfLinearScan63
