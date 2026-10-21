import Mathlib.Algebra.Ring.GeomSum
import Mathlib.Algebra.CharP.Two
import GF128WordSquareFree

/-! The word-list modular squaring loop used by distinct-degree factorization. -/
namespace Cryptopals.GF128WordFrobenius

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordGCD

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

private theorem field_two_zero : (2 : Field) = 0 := by
  have source : (2 : Polynomial (ZMod 2)) = 0 := by
    calc
      (2 : Polynomial (ZMod 2)) = C (2 : ZMod 2) := by rfl
      _ = C 0 := by congr 1
      _ = 0 := by simp
  have mapped := congrArg (AdjoinRoot.mk GF128Polynomial.modulus) source
  simpa only [map_ofNat, map_zero] using mapped

private instance : CharP Field 2 :=
  CharTwo.of_one_ne_zero_of_two_eq_zero one_ne_zero field_two_zero

private instance : CharP (Polynomial Field) 2 := by
  apply CharTwo.of_one_ne_zero_of_two_eq_zero one_ne_zero
  have mapped := congrArg (Polynomial.C : Field →+* Polynomial Field) field_two_zero
  simpa only [map_ofNat, map_zero] using mapped

/-- Square a coefficient list with the verified schoolbook multiplier, then
    take the remainder from the verified Euclidean division loop. -/
def squareModWords (modulus value : List Word)
    (modulusNonempty : trimWords modulus ≠ []) : List Word :=
  (divideWords (schoolbookMultiply value value) modulus modulusNonempty).2

theorem squareModWords_congruent (modulus value : List Word)
    (modulusNonempty : trimWords modulus ≠ []) :
    denote modulus ∣ denote (squareModWords modulus value modulusNonempty) -
      denote value ^ 2 := by
  let quotient := (divideWords (schoolbookMultiply value value)
    modulus modulusNonempty).1
  let remainder := squareModWords modulus value modulusNonempty
  have exactDivision := (divideWords_correct
    (schoolbookMultiply value value) modulus modulusNonempty).1
  have identity : denote remainder + denote modulus * denote quotient =
      denote value ^ 2 := by
    simpa only [remainder, quotient, squareModWords,
      denote_schoolbookMultiply, pow_two] using exactDivision
  refine ⟨-denote quotient, ?_⟩
  calc
    denote remainder - denote value ^ 2 =
        -(denote modulus * denote quotient) := by
          rw [eq_sub_iff_add_eq.mpr identity]
          ring
    _ = denote modulus * -denote quotient := by ring

/-- The concrete repeated-squaring loop, with the modulus fixed throughout. -/
def squareModIter (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) : Nat → List Word → List Word
  | 0, value => value
  | steps + 1, value =>
      squareModWords modulus (squareModIter modulus modulusNonempty steps value)
        modulusNonempty

theorem squareModIter_congruent (modulus value : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (steps : Nat) :
    denote modulus ∣ denote (squareModIter modulus modulusNonempty steps value) -
      denote value ^ (2 ^ steps) := by
  induction steps with
  | zero => simp [squareModIter]
  | succ steps inductionHypothesis =>
      let current := denote (squareModIter modulus modulusNonempty steps value)
      have step := squareModWords_congruent modulus
        (squareModIter modulus modulusNonempty steps value) modulusNonempty
      have powered : denote modulus ∣ current ^ 2 -
          (denote value ^ (2 ^ steps)) ^ 2 :=
        inductionHypothesis.trans
          (sub_dvd_pow_sub_pow current (denote value ^ (2 ^ steps)) 2)
      have combined := dvd_add step powered
      simpa only [squareModIter, pow_succ, pow_mul] using
        (show denote modulus ∣
          denote (squareModWords modulus
            (squareModIter modulus modulusNonempty steps value)
            modulusNonempty) - (denote value ^ (2 ^ steps)) ^ 2 by
          convert combined using 1; ring)

theorem denote_XWords : denote ([0, 1] : List Word) = X := by
  have zero : GF128Rabin.wordToField (0 : Word) = 0 :=
    (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
  change C (GF128Rabin.wordToField (0 : Word)) +
    X * (C (GF128Rabin.wordToField (1 : Word)) + X * 0) = X
  rw [zero, GF128Rabin.wordToField_one, map_zero, map_one]
  ring

/-- `degree` rounds of the host's 128-square Frobenius step, starting at X. -/
def frobeniusModWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) : List Word :=
  squareModIter modulus modulusNonempty (128 * degree) [0, 1]

theorem frobeniusModWords_congruent (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) :
    denote modulus ∣
      denote (frobeniusModWords modulus modulusNonempty degree) -
        X ^ ((2 ^ 128) ^ degree) := by
  have congruence := squareModIter_congruent modulus [0, 1]
    modulusNonempty (128 * degree)
  simpa only [frobeniusModWords, denote_XWords, pow_mul] using congruence

def frobeniusDifferenceWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) : List Word :=
  addWords (frobeniusModWords modulus modulusNonempty degree) [0, 1]

theorem denote_frobeniusDifferenceWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) :
    denote (frobeniusDifferenceWords modulus modulusNonempty degree) =
      denote (frobeniusModWords modulus modulusNonempty degree) - X := by
  rw [frobeniusDifferenceWords, denote_addWords, denote_XWords,
    CharTwo.sub_eq_add]

/-- Every irreducible divisor of the modulus appears in the degree-`d`
    Frobenius gcd exactly when its degree divides `d`. This uses the concrete
    word-list modular-squaring loop, not an abstract `%` stand-in. -/
theorem irreducible_divides_frobenius_difference_iff
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (factor : Polynomial Field) (irreducible : Irreducible factor)
    (factorDivides : factor ∣ denote modulus) (degree : Nat) :
    factor ∣ denote (frobeniusModWords modulus modulusNonempty degree) - X ↔
      factor.natDegree ∣ degree := by
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField
    GF128Rabin.wordToField_bijective.2
  let computed := denote (frobeniusModWords modulus modulusNonempty degree)
  let ideal : Polynomial Field := X ^ ((2 ^ 128) ^ degree)
  have congruence : factor ∣ computed - ideal :=
    factorDivides.trans
      (frobeniusModWords_congruent modulus modulusNonempty degree)
  have sameDivisors : factor ∣ computed - X ↔ factor ∣ ideal - X := by
    constructor
    · intro computedDivides
      have difference := dvd_sub computedDivides congruence
      convert difference using 1; ring
    · intro idealDivides
      have sum := dvd_add idealDivides congruence
      convert sum using 1; ring
  rw [sameDivisors]
  change factor ∣ X ^ ((2 ^ 128) ^ degree) - X ↔ _
  rw [← GF128Rabin.gcm_field_cardinality]
  exact (irreducible.natDegree_dvd_iff_dvd_X_pow_card_pow_sub_X).symm

theorem irreducible_divides_differenceWords_iff
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (factor : Polynomial Field) (irreducible : Irreducible factor)
    (factorDivides : factor ∣ denote modulus) (degree : Nat) :
    factor ∣ denote (frobeniusDifferenceWords modulus modulusNonempty degree) ↔
      factor.natDegree ∣ degree := by
  rw [denote_frobeniusDifferenceWords]
  exact irreducible_divides_frobenius_difference_iff modulus
    modulusNonempty factor irreducible factorDivides degree

/-- The degree bucket is the actual word-list gcd of the current polynomial
    and the modular Frobenius difference used by the host factorizer. -/
def degreeBucketWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) : List Word :=
  monicGcdWords modulus
    (frobeniusDifferenceWords modulus modulusNonempty degree)

theorem irreducible_divides_degreeBucketWords_iff
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (degree : Nat) (factor : Polynomial Field)
    (irreducible : Irreducible factor) :
    factor ∣ denote (degreeBucketWords modulus modulusNonempty degree) ↔
      factor ∣ denote modulus ∧ factor.natDegree ∣ degree := by
  let difference := frobeniusDifferenceWords modulus modulusNonempty degree
  have gcdContract := monicGcdWords_universal modulus difference
  constructor
  · intro dividesBucket
    have dividesModulus : factor ∣ denote modulus :=
      dividesBucket.trans gcdContract.1
    have dividesDifference : factor ∣ denote difference :=
      dividesBucket.trans gcdContract.2.1
    exact ⟨dividesModulus,
      (irreducible_divides_differenceWords_iff modulus modulusNonempty
        factor irreducible dividesModulus degree).mp dividesDifference⟩
  · rintro ⟨dividesModulus, degreeDivides⟩
    exact gcdContract.2.2 factor dividesModulus
      ((irreducible_divides_differenceWords_iff modulus modulusNonempty
        factor irreducible dividesModulus degree).mpr degreeDivides)

/-- Once earlier degree buckets have been removed, every remaining
    irreducible factor has degree at least `degree`. The current gcd then
    contains exactly the factors of that degree. -/
theorem irreducible_divides_exact_degreeBucketWords_iff
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (degree : Nat) (degreePositive : 0 < degree)
    (minimumDegree : ∀ factor : Polynomial Field,
      Irreducible factor → factor ∣ denote modulus → degree ≤ factor.natDegree)
    (factor : Polynomial Field) (irreducible : Irreducible factor) :
    factor ∣ denote (degreeBucketWords modulus modulusNonempty degree) ↔
      factor ∣ denote modulus ∧ factor.natDegree = degree := by
  rw [irreducible_divides_degreeBucketWords_iff modulus modulusNonempty
    degree factor irreducible]
  constructor
  · rintro ⟨dividesModulus, dividesDegree⟩
    have lower := minimumDegree factor irreducible dividesModulus
    have upper := Nat.le_of_dvd degreePositive dividesDegree
    exact ⟨dividesModulus, by omega⟩
  · rintro ⟨dividesModulus, exactDegree⟩
    exact ⟨dividesModulus, by rw [exactDegree]⟩

theorem degreeBucketWords_nonempty (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) :
    trimWords (degreeBucketWords modulus modulusNonempty degree) ≠ [] :=
  monicGcdWords_trim_nonempty_of_left modulus
    (frobeniusDifferenceWords modulus modulusNonempty degree) modulusNonempty

def afterBucketWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) : List Word :=
  (divideWords modulus (degreeBucketWords modulus modulusNonempty degree)
    (degreeBucketWords_nonempty modulus modulusNonempty degree)).1

theorem degreeBucketWords_exact (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) :
    denote (degreeBucketWords modulus modulusNonempty degree) *
      denote (afterBucketWords modulus modulusNonempty degree) = denote modulus :=
  (divideWords_exact_of_dvd modulus
    (degreeBucketWords modulus modulusNonempty degree)
    (degreeBucketWords_nonempty modulus modulusNonempty degree)
    (monicGcdWords_universal modulus
      (frobeniusDifferenceWords modulus modulusNonempty degree)).1).2

theorem afterBucketWords_squarefree (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat)
    (modulusSquarefree : Squarefree (denote modulus)) :
    Squarefree (denote (afterBucketWords modulus modulusNonempty degree)) := by
  apply modulusSquarefree.squarefree_of_dvd
  refine ⟨denote (degreeBucketWords modulus modulusNonempty degree), ?_⟩
  rw [← degreeBucketWords_exact modulus modulusNonempty degree]
  ring

theorem afterBucketWords_nonempty (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat) :
    trimWords (afterBucketWords modulus modulusNonempty degree) ≠ [] := by
  apply trimWords_nonempty_of_denote_nonzero
  intro quotientZero
  have exact := degreeBucketWords_exact modulus modulusNonempty degree
  rw [quotientZero, mul_zero] at exact
  exact (denote_nonzero_of_trim_nonempty modulus modulusNonempty) exact.symm

theorem afterBucketWords_monic (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (degree : Nat)
    (modulusMonic : (denote modulus).Monic) :
    (denote (afterBucketWords modulus modulusNonempty degree)).Monic :=
  divideWords_monic_of_dvd modulus
    (degreeBucketWords modulus modulusNonempty degree)
    (degreeBucketWords_nonempty modulus modulusNonempty degree)
    (monicGcdWords_universal modulus
      (frobeniusDifferenceWords modulus modulusNonempty degree)).1
    (monicGcdWords_is_monic modulus
      (frobeniusDifferenceWords modulus modulusNonempty degree)
      (monicGcdWords_nonempty_of_left modulus
        (frobeniusDifferenceWords modulus modulusNonempty degree)
        modulusNonempty)) modulusMonic

/-- Removing the current exact-degree gcd advances the lower bound on every
    irreducible factor's degree. The square-free invariant prevents a factor
    from surviving in both the bucket and the quotient. -/
theorem afterBucketWords_minimum_degree_succ
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (degree : Nat) (degreePositive : 0 < degree)
    (modulusSquarefree : Squarefree (denote modulus))
    (minimumDegree : ∀ factor : Polynomial Field,
      Irreducible factor → factor ∣ denote modulus → degree ≤ factor.natDegree) :
    ∀ factor : Polynomial Field, Irreducible factor →
      factor ∣ denote (afterBucketWords modulus modulusNonempty degree) →
        degree + 1 ≤ factor.natDegree := by
  intro factor irreducible dividesQuotient
  have dividesModulus : factor ∣ denote modulus := by
    refine dividesQuotient.trans ⟨denote
      (degreeBucketWords modulus modulusNonempty degree), ?_⟩
    rw [← degreeBucketWords_exact modulus modulusNonempty degree]
    ring
  have lower := minimumDegree factor irreducible dividesModulus
  have different : factor.natDegree ≠ degree := by
    intro exactDegree
    have dividesBucket :=
      (irreducible_divides_exact_degreeBucketWords_iff modulus
        modulusNonempty degree degreePositive minimumDegree factor
        irreducible).mpr ⟨dividesModulus, exactDegree⟩
    have coprime : IsRelPrime
        (denote (degreeBucketWords modulus modulusNonempty degree))
        (denote (afterBucketWords modulus modulusNonempty degree)) := by
      apply IsRelPrime.of_squarefree_mul
      rw [degreeBucketWords_exact]
      exact modulusSquarefree
    exact irreducible.not_isUnit
      (coprime dividesBucket dividesQuotient)
  omega

/-- A verified DDF state records the invariant needed by every subsequent
    bucket. The concrete successor computes its bucket and exact quotient. -/
structure DDFState where
  current : List Word
  degree : Nat
  currentNonempty : trimWords current ≠ []
  currentMonic : (denote current).Monic
  currentSquarefree : Squarefree (denote current)
  degreePositive : 0 < degree
  minimumDegree : ∀ factor : Polynomial Field,
    Irreducible factor → factor ∣ denote current → degree ≤ factor.natDegree

def ddfBucket (state : DDFState) : List Word :=
  degreeBucketWords state.current state.currentNonempty state.degree

theorem ddfBucket_squarefree (state : DDFState) :
    Squarefree (denote (ddfBucket state)) :=
  state.currentSquarefree.squarefree_of_dvd
    (monicGcdWords_universal state.current
      (frobeniusDifferenceWords state.current state.currentNonempty
        state.degree)).1

theorem ddfBucket_monic (state : DDFState) :
    (denote (ddfBucket state)).Monic :=
  monicGcdWords_is_monic state.current
    (frobeniusDifferenceWords state.current state.currentNonempty state.degree)
    (monicGcdWords_nonempty_of_left state.current
      (frobeniusDifferenceWords state.current state.currentNonempty state.degree)
      state.currentNonempty)

theorem ddfBucket_irreducible_degree (state : DDFState)
    (factor : Polynomial Field) (irreducible : Irreducible factor)
    (dividesBucket : factor ∣ denote (ddfBucket state)) :
    factor.natDegree = state.degree :=
  (irreducible_divides_exact_degreeBucketWords_iff state.current
    state.currentNonempty state.degree state.degreePositive state.minimumDegree
    factor irreducible).mp dividesBucket |>.2

def ddfStep (state : DDFState) : DDFState :=
  { current := afterBucketWords state.current state.currentNonempty state.degree
    degree := state.degree + 1
    currentNonempty := afterBucketWords_nonempty state.current
      state.currentNonempty state.degree
    currentMonic := afterBucketWords_monic state.current
      state.currentNonempty state.degree state.currentMonic
    currentSquarefree := afterBucketWords_squarefree state.current
      state.currentNonempty state.degree state.currentSquarefree
    degreePositive := by omega
    minimumDegree := afterBucketWords_minimum_degree_succ state.current
      state.currentNonempty state.degree state.degreePositive
      state.currentSquarefree state.minimumDegree }

def ddfIter : Nat → DDFState → DDFState
  | 0, state => state
  | rounds + 1, state => ddfIter rounds (ddfStep state)

theorem ddfStep_reconstruction (state : DDFState) :
    denote (ddfBucket state) * denote (ddfStep state).current =
      denote state.current :=
  degreeBucketWords_exact state.current state.currentNonempty state.degree

def ddfInitial (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (valueSquarefree : Squarefree (denote value)) : DDFState :=
  { current := value
    degree := 1
    currentNonempty := valueNonempty
    currentMonic := valueMonic
    currentSquarefree := valueSquarefree
    degreePositive := by decide
    minimumDegree := by
      intro factor irreducible _
      exact irreducible.natDegree_pos }

/-- Feed an actually certified square-free multiplicity layer into the DDF
    state machine, carrying its verified monicity and square-freeness. -/
def ddfInitialOfCertifiedLayer (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (certified : GF128WordSquareFree.squareFreeCheckedCertified value
      valueNonempty valueMonic = some layers)
    (entry : List Word × Nat) (member : entry ∈ layers) : DDFState := by
  have certificate := GF128WordSquareFree.squareFreeCheckedCertified_sound
    value valueNonempty valueMonic layers certified
  have quality := certificate.2.1 entry member
  have squarefree := certificate.2.2 entry member
  have nonzero : denote entry.1 ≠ 0 := by
    intro zero
    simp [zero] at quality
  exact ddfInitial entry.1
    (trimWords_nonempty_of_denote_nonzero entry.1 nonzero)
    quality.1 squarefree

noncomputable def ddfBucketProduct : List (List Word) → Polynomial Field
  | [] => 1
  | bucket :: rest => denote bucket * ddfBucketProduct rest

def ddfRun : Nat → DDFState → List (List Word) × DDFState
  | 0, state => ([], state)
  | rounds + 1, state =>
      let result := ddfRun rounds (ddfStep state)
      (ddfBucket state :: result.1, result.2)

theorem ddfRun_reconstruction (rounds : Nat) (state : DDFState) :
    ddfBucketProduct (ddfRun rounds state).1 *
      denote (ddfRun rounds state).2.current = denote state.current := by
  induction rounds generalizing state with
  | zero => simp [ddfRun, ddfBucketProduct]
  | succ rounds inductionHypothesis =>
      change denote (ddfBucket state) *
        ddfBucketProduct (ddfRun rounds (ddfStep state)).1 *
          denote (ddfRun rounds (ddfStep state)).2.current = denote state.current
      rw [mul_assoc, inductionHypothesis (ddfStep state)]
      exact ddfStep_reconstruction state

theorem ddfRun_degree (rounds : Nat) (state : DDFState) :
    (ddfRun rounds state).2.degree = state.degree + rounds := by
  induction rounds generalizing state with
  | zero => simp [ddfRun]
  | succ rounds inductionHypothesis =>
      change (ddfRun rounds (ddfStep state)).2.degree = state.degree + (rounds + 1)
      rw [inductionHypothesis (ddfStep state)]
      change state.degree + 1 + rounds = state.degree + (rounds + 1)
      omega

theorem ddfRun_buckets_classified (rounds : Nat) (state : DDFState) :
    ∀ bucket ∈ (ddfRun rounds state).1,
      ∃ degree, state.degree ≤ degree ∧ degree < state.degree + rounds ∧
        ∀ factor : Polynomial Field, Irreducible factor →
          factor ∣ denote bucket → factor.natDegree = degree := by
  induction rounds generalizing state with
  | zero => simp [ddfRun]
  | succ rounds inductionHypothesis =>
      intro bucket member
      change bucket ∈ ddfBucket state :: (ddfRun rounds (ddfStep state)).1 at member
      simp only [List.mem_cons] at member
      rcases member with first | later
      · refine ⟨state.degree, le_rfl, by omega, ?_⟩
        subst bucket
        exact ddfBucket_irreducible_degree state
      · obtain ⟨degree, lower, upper, classified⟩ :=
          inductionHypothesis (ddfStep state) bucket later
        refine ⟨degree, ?_, ?_, classified⟩
        · change state.degree + 1 ≤ degree at lower
          omega
        · change degree < state.degree + 1 + rounds at upper
          omega

theorem ddfRun_buckets_monic_squarefree (rounds : Nat) (state : DDFState) :
    ∀ bucket ∈ (ddfRun rounds state).1,
      (denote bucket).Monic ∧ Squarefree (denote bucket) := by
  induction rounds generalizing state with
  | zero => simp [ddfRun]
  | succ rounds inductionHypothesis =>
      intro bucket member
      change bucket ∈ ddfBucket state :: (ddfRun rounds (ddfStep state)).1 at member
      simp only [List.mem_cons] at member
      rcases member with first | later
      · subst bucket
        exact ⟨ddfBucket_monic state, ddfBucket_squarefree state⟩
      · exact inductionHypothesis (ddfStep state) bucket later

/-- The host DDF loop stops when the remaining degree is below twice the
    current bucket index. At that point a nonunit remainder is irreducible:
    two nonunit factors would each contain an irreducible factor of degree at
    least the current index. -/
theorem ddfTail_irreducible (state : DDFState)
    (tailNonunit : denote state.current ≠ 1)
    (stop : (denote state.current).natDegree < 2 * state.degree) :
    Irreducible (denote state.current) := by
  apply state.currentMonic.irreducible_iff_natDegree.mpr
  refine ⟨tailNonunit, ?_⟩
  intro left right leftMonic rightMonic productEq
  by_contra neitherZero
  have leftPositive : 0 < left.natDegree := by
    by_contra notPositive
    have zero : left.natDegree = 0 := by omega
    exact neitherZero (Or.inl zero)
  have rightPositive : 0 < right.natDegree := by
    by_contra notPositive
    have zero : right.natDegree = 0 := by omega
    exact neitherZero (Or.inr zero)
  have leftNotUnit : ¬IsUnit left := by
    intro unit
    have one := leftMonic.eq_one_of_isUnit unit
    simp [one] at leftPositive
  have rightNotUnit : ¬IsUnit right := by
    intro unit
    have one := rightMonic.eq_one_of_isUnit unit
    simp [one] at rightPositive
  obtain ⟨leftFactor, leftIrreducible, leftDivides⟩ :=
    WfDvdMonoid.exists_irreducible_factor leftNotUnit leftMonic.ne_zero
  obtain ⟨rightFactor, rightIrreducible, rightDivides⟩ :=
    WfDvdMonoid.exists_irreducible_factor rightNotUnit rightMonic.ne_zero
  have leftInCurrent : leftFactor ∣ denote state.current :=
    leftDivides.trans ⟨right, productEq.symm⟩
  have rightInCurrent : rightFactor ∣ denote state.current :=
    rightDivides.trans ⟨left, by rw [← productEq]; ring⟩
  have leftLower := state.minimumDegree leftFactor leftIrreducible leftInCurrent
  have rightLower := state.minimumDegree rightFactor rightIrreducible rightInCurrent
  have leftBound := Polynomial.natDegree_le_of_dvd leftDivides leftMonic.ne_zero
  have rightBound := Polynomial.natDegree_le_of_dvd rightDivides rightMonic.ne_zero
  have productDegree : (denote state.current).natDegree =
      left.natDegree + right.natDegree := by
    rw [← productEq, leftMonic.natDegree_mul rightMonic]
  omega

/-- A fixed budget of the input degree suffices for complete DDF extraction.
    Beyond that many rounds, no nonunit remainder could contain an
    irreducible factor with the invariant's minimum degree. -/
theorem ddfRun_exhaustive_remainder_one (state : DDFState) :
    denote (ddfRun (denote state.current).natDegree state).2.current = 1 := by
  let rounds := (denote state.current).natDegree
  let finalState := (ddfRun rounds state).2
  have finalDivides : denote finalState.current ∣ denote state.current := by
    refine ⟨ddfBucketProduct (ddfRun rounds state).1, ?_⟩
    calc
      denote state.current =
          ddfBucketProduct (ddfRun rounds state).1 *
            denote finalState.current :=
              (ddfRun_reconstruction rounds state).symm
      _ = denote finalState.current *
            ddfBucketProduct (ddfRun rounds state).1 := by ring
  have finalDegreeLe : (denote finalState.current).natDegree ≤ rounds :=
    Polynomial.natDegree_le_of_dvd finalDivides
      (denote_nonzero_of_trim_nonempty state.current state.currentNonempty)
  have finalIndex : finalState.degree = state.degree + rounds :=
    ddfRun_degree rounds state
  by_contra notOne
  have notUnit : ¬ IsUnit (denote finalState.current) := by
    intro unit
    exact notOne (finalState.currentMonic.eq_one_of_isUnit unit)
  obtain ⟨factor, irreducible, dividesFinal⟩ :=
    WfDvdMonoid.exists_irreducible_factor notUnit
      finalState.currentMonic.ne_zero
  have factorLower := finalState.minimumDegree factor irreducible dividesFinal
  have factorUpper := Polynomial.natDegree_le_of_dvd dividesFinal
    finalState.currentMonic.ne_zero
  have startPositive := state.degreePositive
  omega

theorem ddfRun_exhaustive_reconstruction (state : DDFState) :
    ddfBucketProduct (ddfRun (denote state.current).natDegree state).1 =
      denote state.current := by
  have reconstruction := ddfRun_reconstruction
    (denote state.current).natDegree state
  rw [ddfRun_exhaustive_remainder_one, mul_one] at reconstruction
  exact reconstruction

theorem ddfRun_exhaustive_certificate (state : DDFState) :
    let buckets := (ddfRun (denote state.current).natDegree state).1
    ddfBucketProduct buckets = denote state.current ∧
      ∀ bucket ∈ buckets,
        (denote bucket).Monic ∧ Squarefree (denote bucket) ∧
          ∃ degree, state.degree ≤ degree ∧
            degree < state.degree + (denote state.current).natDegree ∧
            ∀ factor : Polynomial Field, Irreducible factor →
              factor ∣ denote bucket → factor.natDegree = degree := by
  constructor
  · exact ddfRun_exhaustive_reconstruction state
  · intro bucket member
    obtain ⟨monic, squarefree⟩ :=
      ddfRun_buckets_monic_squarefree _ state bucket member
    obtain ⟨degree, lower, upper, classified⟩ :=
      ddfRun_buckets_classified _ state bucket member
    exact ⟨monic, squarefree, degree, lower, upper, classified⟩

end Cryptopals.GF128WordFrobenius
