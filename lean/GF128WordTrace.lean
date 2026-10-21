import GF128WordFrobenius
import Mathlib.Tactic.FinCases

/-! The executable modular absolute-trace loop used by equal-degree splitting. -/
namespace Cryptopals.GF128WordTrace

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordGCD
open GF128WordFrobenius

set_option maxRecDepth 10000

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

private theorem zmod2_binary (bit : ZMod 2) : bit = 0 ∨ bit = 1 := by
  fin_cases bit
  · exact Or.inl rfl
  · exact Or.inr rfl

def Congruent (modulus left right : Polynomial Field) : Prop :=
  modulus ∣ left - right

private theorem congruent_refl (modulus value : Polynomial Field) :
    Congruent modulus value value := by
  simp [Congruent]

private theorem congruent_add (modulus left₁ right₁ left₂ right₂ : Polynomial Field)
    (first : Congruent modulus left₁ right₁)
    (second : Congruent modulus left₂ right₂) :
    Congruent modulus (left₁ + left₂) (right₁ + right₂) := by
  unfold Congruent at *
  convert dvd_add first second using 1; ring

private theorem congruent_trans (modulus left middle right : Polynomial Field)
    (first : Congruent modulus left middle)
    (second : Congruent modulus middle right) :
    Congruent modulus left right := by
  unfold Congruent at *
  convert dvd_add first second using 1; ring

private theorem congruent_square (modulus left right : Polynomial Field)
    (relation : Congruent modulus left right) :
    Congruent modulus (left ^ 2) (right ^ 2) := by
  unfold Congruent at *
  exact relation.trans (sub_dvd_pow_sub_pow left right 2)

/-- The same accumulator and term updates as `_trace_mod` / `Trace`: add the
    current term, then square and reduce it for the next iteration. -/
def traceLoopWords (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → List Word × List Word
  | 0, term, accumulator => (term, accumulator)
  | steps + 1, term, accumulator =>
      traceLoopWords modulus modulusNonempty steps
        (squareModWords modulus term modulusNonempty)
        (trimWords (addWords accumulator term))

noncomputable def traceLoopModel :
    Nat → Polynomial Field → Polynomial Field → Polynomial Field × Polynomial Field
  | 0, term, accumulator => (term, accumulator)
  | steps + 1, term, accumulator =>
      traceLoopModel steps (term ^ 2) (accumulator + term)

theorem traceLoopWords_refines (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (modelTerm modelAccumulator : Polynomial Field)
    (termCongruent : Congruent (denote modulus) (denote term) modelTerm)
    (accumulatorCongruent : Congruent (denote modulus)
      (denote accumulator) modelAccumulator) :
    Congruent (denote modulus)
      (denote (traceLoopWords modulus modulusNonempty steps term accumulator).1)
      (traceLoopModel steps modelTerm modelAccumulator).1 ∧
    Congruent (denote modulus)
      (denote (traceLoopWords modulus modulusNonempty steps term accumulator).2)
      (traceLoopModel steps modelTerm modelAccumulator).2 := by
  induction steps generalizing term accumulator modelTerm modelAccumulator with
  | zero => exact ⟨termCongruent, accumulatorCongruent⟩
  | succ steps inductionHypothesis =>
      have nextTerm : Congruent (denote modulus)
          (denote (squareModWords modulus term modulusNonempty))
          (modelTerm ^ 2) :=
        congruent_trans _ _ _ _
          (squareModWords_congruent modulus term modulusNonempty)
          (congruent_square _ _ _ termCongruent)
      have nextAccumulator : Congruent (denote modulus)
          (denote (trimWords (addWords accumulator term)))
          (modelAccumulator + modelTerm) := by
        rw [denote_trimWords, denote_addWords]
        exact congruent_add _ _ _ _ _ accumulatorCongruent termCongruent
      exact inductionHypothesis _ _ _ _ nextTerm nextAccumulator

theorem traceLoopWords_accumulator_canonical (modulus : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (accumulatorCanonical : trimWords accumulator = accumulator) :
    trimWords (traceLoopWords modulus modulusNonempty steps term accumulator).2 =
      (traceLoopWords modulus modulusNonempty steps term accumulator).2 := by
  induction steps generalizing term accumulator with
  | zero => exact accumulatorCanonical
  | succ steps inductionHypothesis =>
      exact inductionHypothesis _ _ (trimWords_idempotent _)

private theorem polynomial_square_power (value : Polynomial Field) (index : Nat) :
    (value ^ 2) ^ (2 ^ index) = value ^ (2 ^ (index + 1)) := by
  rw [← pow_mul, pow_succ]
  congr 1
  omega

theorem traceLoopModel_sum (steps : Nat)
    (term accumulator : Polynomial Field) :
    (traceLoopModel steps term accumulator).2 =
      accumulator + ∑ index ∈ Finset.range steps, term ^ (2 ^ index) := by
  induction steps generalizing term accumulator with
  | zero => simp [traceLoopModel]
  | succ steps inductionHypothesis =>
      rw [traceLoopModel, inductionHypothesis, Finset.sum_range_succ']
      simp only [polynomial_square_power, pow_zero, pow_one]
      abel

def seedRemainderWords (modulus seed : List Word)
    (modulusNonempty : trimWords modulus ≠ []) : List Word :=
  (divideWords seed modulus modulusNonempty).2

theorem seedRemainderWords_congruent (modulus seed : List Word)
    (modulusNonempty : trimWords modulus ≠ []) :
    Congruent (denote modulus)
      (denote (seedRemainderWords modulus seed modulusNonempty)) (denote seed) := by
  let quotient := (divideWords seed modulus modulusNonempty).1
  have identity := (divideWords_correct seed modulus modulusNonempty).1
  change denote (seedRemainderWords modulus seed modulusNonempty) +
    denote modulus * denote quotient = denote seed at identity
  unfold Congruent
  refine ⟨-denote quotient, ?_⟩
  rw [eq_sub_iff_add_eq.mpr identity]
  ring

theorem seedRemainderWords_aeval_at_root {E : Type*}
    [CommRing E] [Algebra Field E]
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (root : E) (rootOf : aeval root (denote modulus) = 0) :
    aeval root (denote (seedRemainderWords modulus seed modulusNonempty)) =
      aeval root (denote seed) := by
  obtain ⟨quotient, equation⟩ :=
    seedRemainderWords_congruent modulus seed modulusNonempty
  have evaluated := congrArg (aeval root) equation
  simp only [map_sub, map_mul, rootOf, zero_mul] at evaluated
  exact sub_eq_zero.mp evaluated

def traceModWords (modulus seed : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (steps : Nat) : List Word :=
  (traceLoopWords modulus modulusNonempty steps
    (seedRemainderWords modulus seed modulusNonempty) []).2

theorem traceModWords_canonical (modulus seed : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (steps : Nat) :
    trimWords (traceModWords modulus seed modulusNonempty steps) =
      traceModWords modulus seed modulusNonempty steps :=
  traceLoopWords_accumulator_canonical modulus modulusNonempty steps
    (seedRemainderWords modulus seed modulusNonempty) [] (by rfl)

theorem traceModWords_congruent (modulus seed : List Word)
    (modulusNonempty : trimWords modulus ≠ []) (steps : Nat) :
    Congruent (denote modulus)
      (denote (traceModWords modulus seed modulusNonempty steps))
      (∑ index ∈ Finset.range steps, denote seed ^ (2 ^ index)) := by
  have refinement := (traceLoopWords_refines modulus modulusNonempty steps
    (seedRemainderWords modulus seed modulusNonempty) [] (denote seed) 0
    (seedRemainderWords_congruent modulus seed modulusNonempty)
    (by simpa only [denote] using congruent_refl (denote modulus) 0)).2
  rw [traceLoopModel_sum] at refinement
  simpa only [traceModWords, zero_add] using refinement

/-- Congruence becomes exact evaluation at any root in any coefficient-field
    algebra, including the finite extensions used by nonlinear EDF factors. -/
theorem traceModWords_aeval_at_root {E : Type*}
    [CommRing E] [Algebra Field E]
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (steps : Nat) (root : E)
    (rootOf : aeval root (denote modulus) = 0) :
    aeval root (denote (traceModWords modulus seed modulusNonempty steps)) =
      ∑ index ∈ Finset.range steps, (aeval root (denote seed)) ^ (2 ^ index) := by
  obtain ⟨quotient, equation⟩ :=
    traceModWords_congruent modulus seed modulusNonempty steps
  have vanished := congrArg (aeval root) equation
  simp only [map_sub, map_mul, rootOf, zero_mul] at vanished
  have evaluated : aeval root
      (denote (traceModWords modulus seed modulusNonempty steps)) =
      aeval root (∑ index ∈ Finset.range steps,
        denote seed ^ (2 ^ index)) := sub_eq_zero.mp vanished
  simpa only [map_sum, map_pow] using evaluated

theorem traceModWords_absolute_trace {E : Type*}
    [_root_.Field E] [Finite E] [Algebra Field E] [Algebra (ZMod 2) E]
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (root : E) (rootOf : aeval root (denote modulus) = 0) :
    aeval root (denote (traceModWords modulus seed modulusNonempty
      (Module.finrank (ZMod 2) E))) =
        algebraMap (ZMod 2) E
          (Algebra.trace (ZMod 2) E (aeval root (denote seed))) := by
  rw [traceModWords_aeval_at_root modulus seed modulusNonempty
    (Module.finrank (ZMod 2) E) root rootOf]
  have formula := FiniteField.algebraMap_trace_eq_sum_pow (ZMod 2) E
    (aeval root (denote seed))
  simpa only [show Nat.card (ZMod 2) = 2 by simp] using formula.symm

theorem traceModWords_degree_trace {E : Type*}
    [_root_.Field E] [Finite E] [Algebra Field E] [Algebra (ZMod 2) E]
    [IsScalarTower (ZMod 2) Field E]
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (degree : Nat) (extensionDegree : Module.finrank Field E = degree)
    (root : E) (rootOf : aeval root (denote modulus) = 0) :
    aeval root (denote (traceModWords modulus seed modulusNonempty
      (128 * degree))) =
        algebraMap (ZMod 2) E
          (Algebra.trace (ZMod 2) E (aeval root (denote seed))) := by
  have dimension : Module.finrank (ZMod 2) E = 128 * degree := by
    calc
      Module.finrank (ZMod 2) E =
          Module.finrank (ZMod 2) Field * Module.finrank Field E :=
            (Module.finrank_mul_finrank (ZMod 2) Field E).symm
      _ = 128 * degree := by rw [GF128Trace.field_dimension, extensionDegree]
  rw [← dimension]
  exact traceModWords_absolute_trace modulus seed modulusNonempty root rootOf

theorem traceModWords_degree_trace_binary {E : Type*}
    [_root_.Field E] [Finite E] [Algebra Field E] [Algebra (ZMod 2) E]
    [IsScalarTower (ZMod 2) Field E]
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (degree : Nat) (extensionDegree : Module.finrank Field E = degree)
    (root : E) (rootOf : aeval root (denote modulus) = 0) :
    aeval root (denote (traceModWords modulus seed modulusNonempty
      (128 * degree))) = 0 ∨
    aeval root (denote (traceModWords modulus seed modulusNonempty
      (128 * degree))) = 1 := by
  rw [traceModWords_degree_trace modulus seed modulusNonempty degree
    extensionDegree root rootOf]
  let bit : ZMod 2 := Algebra.trace (ZMod 2) E (aeval root (denote seed))
  rcases zmod2_binary bit with zero | one
  · left; simp [bit, zero]
  · right; simp [bit, one]

/-- Specialize the `128d` trace loop to the quotient field of any
    irreducible degree-`d` factor of the modulus. -/
theorem traceModWords_at_irreducible_factor
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (factor : Polynomial Field) (irreducible : Irreducible factor)
    (factorDivides : factor ∣ denote modulus) :
    let E := AdjoinRoot factor
    aeval (AdjoinRoot.root factor)
        (denote (traceModWords modulus seed modulusNonempty
          (128 * factor.natDegree))) =
      algebraMap (ZMod 2) E
        (Algebra.trace (ZMod 2) E
          (aeval (AdjoinRoot.root factor) (denote seed))) := by
  let _ : Fact (Irreducible factor) := ⟨irreducible⟩
  let E := AdjoinRoot factor
  let _ : _root_.Field E := inferInstance
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField
    GF128Rabin.wordToField_bijective.2
  let _ : Fintype Field := Fintype.ofFinite Field
  let _ : Finite E := Finite.of_injective
    (AdjoinRoot.powerBasis irreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis irreducible.ne_zero).basis.repr.injective
  have extensionDegree : Module.finrank Field E = factor.natDegree := by
    calc
      Module.finrank Field E =
          (AdjoinRoot.powerBasis irreducible.ne_zero).dim :=
            (AdjoinRoot.powerBasis irreducible.ne_zero).finrank
      _ = factor.natDegree := rfl
  have rootFactor : aeval (AdjoinRoot.root factor) factor = 0 := by
    simp
  have rootModulus : aeval (AdjoinRoot.root factor) (denote modulus) = 0 := by
    obtain ⟨quotient, equation⟩ := factorDivides
    rw [equation, map_mul, rootFactor, zero_mul]
  exact traceModWords_degree_trace modulus seed modulusNonempty
    factor.natDegree extensionDegree (AdjoinRoot.root factor) rootModulus

/-- Distinct irreducible components admit a polynomial seed whose absolute
    trace is zero in the first quotient and nonzero in the second.  This is
    the finite-field nondegeneracy argument behind the EDF fallback; the
    finite coefficient-monomial scan still requires a separate refinement. -/
theorem polynomial_seed_separates_irreducible_components
    (left right : Polynomial Field) (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right) (rightNotDividesLeft : ¬ right ∣ left) :
    ∃ seed : Polynomial Field,
      Algebra.trace (ZMod 2) (AdjoinRoot left)
        (aeval (AdjoinRoot.root left) seed) = 0 ∧
      Algebra.trace (ZMod 2) (AdjoinRoot right)
        (aeval (AdjoinRoot.root right) seed) ≠ 0 := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField
    GF128Rabin.wordToField_bijective.2
  let _ : Fintype Field := Fintype.ofFinite Field
  let _ : Finite (AdjoinRoot right) := Finite.of_injective
    (AdjoinRoot.powerBasis rightIrreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis rightIrreducible.ne_zero).basis.repr.injective
  let delta : AdjoinRoot right := aeval (AdjoinRoot.root right) left
  have deltaNonzero : delta ≠ 0 := by
    simpa only [delta, AdjoinRoot.aeval_eq] using
      (AdjoinRoot.mk_eq_zero.not.mpr rightNotDividesLeft)
  have valueExists : ∃ value : AdjoinRoot right,
      Algebra.trace (ZMod 2) (AdjoinRoot right) (delta * value) ≠ 0 := by
    by_contra noValue
    push Not at noValue
    have zeroForm : (Algebra.traceForm (ZMod 2) (AdjoinRoot right)) delta = 0 := by
      ext value
      simpa only [Algebra.traceForm_apply, LinearMap.zero_apply] using noValue value
    apply deltaNonzero
    apply (traceForm_nondegenerate (ZMod 2) (AdjoinRoot right)).1 delta
    intro value
    rw [zeroForm]
    rfl
  obtain ⟨value, traceNonzero⟩ := valueExists
  obtain ⟨polynomial, polynomialValue⟩ := AdjoinRoot.mk_surjective value
  refine ⟨left * polynomial, ?_, ?_⟩
  · simp
  · simpa only [map_mul, AdjoinRoot.aeval_eq, polynomialValue, delta] using
      traceNonzero

/-- Every polynomial over the represented field has a finite little-endian
    coefficient-word encoding, so the component-separating seed above can be
    passed to the exact word-list trace loop. -/
theorem denote_surjective : Function.Surjective denote := by
  intro polynomial
  induction polynomial using Polynomial.induction_on with
  | C coefficient =>
      obtain ⟨word, represents⟩ := GF128Rabin.wordToField_bijective.2 coefficient
      exact ⟨[word], by simp [denote, represents]⟩
  | add left right leftHypothesis rightHypothesis =>
      obtain ⟨leftWords, leftEquation⟩ := leftHypothesis
      obtain ⟨rightWords, rightEquation⟩ := rightHypothesis
      exact ⟨addWords leftWords rightWords, by
        rw [denote_addWords, leftEquation, rightEquation]⟩
  | monomial index coefficient hypothesis =>
      obtain ⟨words, equation⟩ := hypothesis
      refine ⟨0 :: words, ?_⟩
      have zero : GF128Rabin.wordToField 0 = 0 :=
        (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
      rw [denote, zero, map_zero, zero_add, equation, pow_succ]
      ring

/-- For two distinct equal-degree irreducible factors of one modulus, some
    concrete coefficient-word seed makes the executable `128d` trace loop
    evaluate to opposite bits in their respective quotient fields. -/
theorem word_seed_separates_equal_degree_components
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (rightNotDividesLeft : ¬ right ∣ left)
    (leftDivides : left ∣ denote modulus)
    (rightDivides : right ∣ denote modulus)
    (sameDegree : left.natDegree = right.natDegree) :
    ∃ seed : List Word,
      aeval (AdjoinRoot.root left)
        (denote (traceModWords modulus seed modulusNonempty
          (128 * left.natDegree))) = 0 ∧
      aeval (AdjoinRoot.root right)
        (denote (traceModWords modulus seed modulusNonempty
          (128 * left.natDegree))) = 1 := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  obtain ⟨polynomial, leftZero, rightNonzero⟩ :=
    polynomial_seed_separates_irreducible_components left right
      leftIrreducible rightIrreducible rightNotDividesLeft
  obtain ⟨seed, represents⟩ := denote_surjective polynomial
  refine ⟨seed, ?_, ?_⟩
  · rw [traceModWords_at_irreducible_factor modulus seed modulusNonempty left
      leftIrreducible leftDivides, represents, leftZero, map_zero]
  · rw [sameDegree, traceModWords_at_irreducible_factor modulus seed
      modulusNonempty right rightIrreducible rightDivides, represents]
    have traceOne : Algebra.trace (ZMod 2) (AdjoinRoot right)
        (aeval (AdjoinRoot.root right) polynomial) = 1 := by
      rcases zmod2_binary (Algebra.trace (ZMod 2) (AdjoinRoot right)
        (aeval (AdjoinRoot.root right) polynomial)) with zero | one
      · exact False.elim (rightNonzero zero)
      · exact one
    rw [traceOne, map_one]

/-- An equal-degree bucket with two different irreducible components admits
    a concrete word-list seed for which the production-style Euclidean gcd
    is a proper nonconstant factor.  This existential result does not yet
    identify one of the host's finite coefficient-monomial scan seeds. -/
theorem word_trace_admits_proper_gcd
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (rightNotDividesLeft : ¬ right ∣ left)
    (leftDivides : left ∣ denote modulus)
    (rightDivides : right ∣ denote modulus)
    (sameDegree : left.natDegree = right.natDegree) :
    ∃ seed : List Word,
      let split := monicGcdWords modulus
        (traceModWords modulus seed modulusNonempty (128 * left.natDegree))
      0 < (denote split).natDegree ∧
        (denote split).natDegree < (denote modulus).natDegree := by
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  obtain ⟨seed, leftZero, rightOne⟩ :=
    word_seed_separates_equal_degree_components modulus modulusNonempty
      left right leftIrreducible rightIrreducible rightNotDividesLeft
      leftDivides rightDivides sameDegree
  let trace := traceModWords modulus seed modulusNonempty (128 * left.natDegree)
  let split := monicGcdWords modulus trace
  have leftDividesTrace : left ∣ denote trace := by
    apply (AdjoinRoot.mk_eq_zero).mp
    simpa only [AdjoinRoot.aeval_eq] using leftZero
  have rightNotDividesTrace : ¬ right ∣ denote trace := by
    intro divides
    have traceZero : aeval (AdjoinRoot.root right) (denote trace) = 0 := by
      rw [AdjoinRoot.aeval_eq]
      exact (AdjoinRoot.mk_eq_zero).mpr divides
    exact one_ne_zero (rightOne.symm.trans traceZero)
  have contract := monicGcdWords_universal modulus trace
  have splitDivides : denote split ∣ denote modulus := contract.1
  have splitDividesTrace : denote split ∣ denote trace := contract.2.1
  have leftDividesSplit : left ∣ denote split :=
    contract.2.2 left leftDivides leftDividesTrace
  have modulusNonzero : denote modulus ≠ 0 := by
    intro zero
    have top := canonical_leadingCoeff_nonzero modulus modulusNonempty
    exact top (by rw [denote_trimWords, zero, leadingCoeff_zero])
  have splitNonzero : denote split ≠ 0 :=
    ne_zero_of_dvd_ne_zero modulusNonzero splitDivides
  have positive : 0 < (denote split).natDegree := by
    have bound := Polynomial.natDegree_le_of_dvd leftDividesSplit splitNonzero
    exact lt_of_lt_of_le leftIrreducible.natDegree_pos bound
  have strict : (denote split).natDegree < (denote modulus).natDegree := by
    by_contra notLess
    have reverse : (denote modulus).natDegree ≤ (denote split).natDegree :=
      Nat.le_of_not_gt notLess
    have associated := Polynomial.associated_of_dvd_of_natDegree_le
      splitDivides modulusNonzero reverse
    have modulusDividesSplit : denote modulus ∣ denote split := associated.dvd'
    exact rightNotDividesTrace
      ((rightDivides.trans modulusDividesSplit).trans splitDividesTrace)
  exact ⟨seed, positive, strict⟩

/-- A coefficient-field constant has the same binary absolute trace in all
    extensions of a given degree. This justifies omitting the constant
    monomial from the equal-degree splitter's separating basis. -/
theorem absolute_trace_of_coefficient {E : Type*}
    [_root_.Field E] [Finite E] [Algebra Field E] [Algebra (ZMod 2) E]
    [IsScalarTower (ZMod 2) Field E]
    [Module.Finite (ZMod 2) Field] (coefficient : Field) :
    Algebra.trace (ZMod 2) E (algebraMap Field E coefficient) =
      Algebra.trace (ZMod 2) Field
        ((Module.finrank Field E) • coefficient) := by
  rw [← Algebra.trace_trace (R := ZMod 2) (S := Field) (T := E)]
  rw [Algebra.trace_algebraMap]

theorem constant_trace_equal_degree
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (sameDegree : left.natDegree = right.natDegree)
    (coefficient : Field) :
    Algebra.trace (ZMod 2) (AdjoinRoot left)
      (aeval (AdjoinRoot.root left) (C coefficient)) =
    Algebra.trace (ZMod 2) (AdjoinRoot right)
      (aeval (AdjoinRoot.root right) (C coefficient)) := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField
    GF128Rabin.wordToField_bijective.2
  let _ : Fintype Field := Fintype.ofFinite Field
  let _ : Finite (AdjoinRoot left) := Finite.of_injective
    (AdjoinRoot.powerBasis leftIrreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis leftIrreducible.ne_zero).basis.repr.injective
  let _ : Finite (AdjoinRoot right) := Finite.of_injective
    (AdjoinRoot.powerBasis rightIrreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis rightIrreducible.ne_zero).basis.repr.injective
  have leftDegree : Module.finrank Field (AdjoinRoot left) = left.natDegree := by
    calc
      Module.finrank Field (AdjoinRoot left) =
          (AdjoinRoot.powerBasis leftIrreducible.ne_zero).dim :=
            (AdjoinRoot.powerBasis leftIrreducible.ne_zero).finrank
      _ = left.natDegree := rfl
  have rightDegree : Module.finrank Field (AdjoinRoot right) = right.natDegree := by
    calc
      Module.finrank Field (AdjoinRoot right) =
          (AdjoinRoot.powerBasis rightIrreducible.ne_zero).dim :=
            (AdjoinRoot.powerBasis rightIrreducible.ne_zero).finrank
      _ = right.natDegree := rfl
  simp only [aeval_C]
  rw [absolute_trace_of_coefficient, absolute_trace_of_coefficient,
    leftDegree, rightDegree, sameDegree]

/-- The exact 128 one-bit coefficient words detect a difference between any
    two binary-linear measurements of a field coefficient. This is the
    coefficient-level spanning lemma needed by the finite EDF seed scan. -/
theorem word_basis_detects_linear_difference
    (left right : Field →ₗ[ZMod 2] ZMod 2)
    (coefficient : Field) (different : left coefficient ≠ right coefficient) :
    ∃ index : Fin 128,
      left (GF128Rabin.wordToField (GF128Trace.wordBasis index)) ≠
        right (GF128Rabin.wordToField (GF128Trace.wordBasis index)) := by
  let basis := (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis
  by_contra noIndex
  push Not at noIndex
  have basisEqual : ∀ index : Fin GF128Polynomial.modulus.natDegree,
      left (basis index) = right (basis index) := by
    intro index
    let bit : Fin 128 :=
      ⟨index.val, by simpa only [GF128Polynomial.modulus_natDegree] using index.isLt⟩
    have mapped : GF128Rabin.wordToField (GF128Trace.wordBasis bit) =
        basis index := by
      rw [GF128Trace.wordBasis_maps_to_powerBasis]
      congr 1
    rw [← mapped]
    exact noIndex bit
  apply different
  calc
    left coefficient = left (∑ index, basis.repr coefficient index • basis index) := by
      rw [basis.sum_repr]
    _ = ∑ index, basis.repr coefficient index • left (basis index) := by
      simp only [map_sum, map_smul]
    _ = ∑ index, basis.repr coefficient index • right (basis index) := by
      apply Finset.sum_congr rfl
      intro index _
      rw [basisEqual index]
    _ = right (∑ index, basis.repr coefficient index • basis index) := by
      simp only [map_sum, map_smul]
    _ = right coefficient := by rw [basis.sum_repr]

/-- At each fixed polynomial power, tracing a coefficient times the power of
    a quotient-field root is binary-linear in the coefficient. -/
noncomputable def coefficientTraceMap {E : Type*}
    [_root_.Field E] [Finite E] [Algebra Field E] [Algebra (ZMod 2) E]
    [IsScalarTower (ZMod 2) Field E]
    (root : E) (power : Nat) : Field →ₗ[ZMod 2] ZMod 2 where
  toFun coefficient :=
    Algebra.trace (ZMod 2) E (algebraMap Field E coefficient * root ^ power)
  map_add' left right := by
    simp only [map_add, add_mul]
  map_smul' bit coefficient := by
    change Algebra.trace (ZMod 2) E
        (algebraMap Field E (bit • coefficient) * root ^ power) =
      bit • Algebra.trace (ZMod 2) E
        (algebraMap Field E coefficient * root ^ power)
    rw [Algebra.smul_def, (algebraMap Field E).map_mul,
      ← IsScalarTower.algebraMap_apply (ZMod 2) Field E,
      ← Algebra.smul_def, smul_mul_assoc, map_smul]

theorem monomial_trace_word_basis_detects_difference
    {Left Right : Type*}
    [_root_.Field Left] [Finite Left]
    [Algebra Field Left] [Algebra (ZMod 2) Left]
    [IsScalarTower (ZMod 2) Field Left]
    [_root_.Field Right] [Finite Right]
    [Algebra Field Right] [Algebra (ZMod 2) Right]
    [IsScalarTower (ZMod 2) Field Right]
    (leftRoot : Left) (rightRoot : Right) (power : Nat)
    (coefficient : Field)
    (different :
      Algebra.trace (ZMod 2) Left
          (algebraMap Field Left coefficient * leftRoot ^ power) ≠
        Algebra.trace (ZMod 2) Right
          (algebraMap Field Right coefficient * rightRoot ^ power)) :
    ∃ index : Fin 128,
      Algebra.trace (ZMod 2) Left
          (algebraMap Field Left
            (GF128Rabin.wordToField (GF128Trace.wordBasis index)) *
            leftRoot ^ power) ≠
        Algebra.trace (ZMod 2) Right
          (algebraMap Field Right
            (GF128Rabin.wordToField (GF128Trace.wordBasis index)) *
            rightRoot ^ power) := by
  exact word_basis_detects_linear_difference
    (coefficientTraceMap leftRoot power)
    (coefficientTraceMap rightRoot power) coefficient different

private theorem trace_shifted_cons {E : Type*}
    [_root_.Field E] [Finite E]
    [Algebra Field E] [Algebra (ZMod 2) E]
    [IsScalarTower (ZMod 2) Field E]
    (root : E) (offset : Nat) (head : Word) (rest : List Word) :
    Algebra.trace (ZMod 2) E
        (aeval root (X ^ offset * denote (head :: rest))) =
      Algebra.trace (ZMod 2) E
          (algebraMap Field E (GF128Rabin.wordToField head) * root ^ offset) +
        Algebra.trace (ZMod 2) E
          (aeval root (X ^ (offset + 1) * denote rest)) := by
  have decomposition : X ^ offset * denote (head :: rest) =
      C (GF128Rabin.wordToField head) * X ^ offset +
        X ^ (offset + 1) * denote rest := by
    simp only [denote, pow_succ]
    ring
  rw [decomposition]
  simp

/-- A trace difference on a finite word-list polynomial is witnessed by a
    one-bit coefficient at one of that list's actual polynomial powers. -/
theorem word_list_trace_difference_has_basis_monomial
    {Left Right : Type*}
    [_root_.Field Left] [Finite Left]
    [Algebra Field Left] [Algebra (ZMod 2) Left]
    [IsScalarTower (ZMod 2) Field Left]
    [_root_.Field Right] [Finite Right]
    [Algebra Field Right] [Algebra (ZMod 2) Right]
    [IsScalarTower (ZMod 2) Field Right]
    (leftRoot : Left) (rightRoot : Right)
    (words : List Word) (offset : Nat)
    (different :
      Algebra.trace (ZMod 2) Left
          (aeval leftRoot (X ^ offset * denote words)) ≠
        Algebra.trace (ZMod 2) Right
          (aeval rightRoot (X ^ offset * denote words))) :
    ∃ index : Nat, index < words.length ∧
      ∃ bit : Fin 128,
        Algebra.trace (ZMod 2) Left
          (algebraMap Field Left
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            leftRoot ^ (offset + index)) ≠
        Algebra.trace (ZMod 2) Right
          (algebraMap Field Right
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            rightRoot ^ (offset + index)) := by
  induction words generalizing offset with
  | nil =>
      simp [denote] at different
  | cons head rest inductionHypothesis =>
      rw [trace_shifted_cons leftRoot offset head rest,
        trace_shifted_cons rightRoot offset head rest] at different
      by_cases headDifferent :
          Algebra.trace (ZMod 2) Left
              (algebraMap Field Left (GF128Rabin.wordToField head) *
                leftRoot ^ offset) ≠
            Algebra.trace (ZMod 2) Right
              (algebraMap Field Right (GF128Rabin.wordToField head) *
                rightRoot ^ offset)
      · obtain ⟨bit, bitDifferent⟩ :=
          monomial_trace_word_basis_detects_difference leftRoot rightRoot
            offset (GF128Rabin.wordToField head) headDifferent
        exact ⟨0, by simp, bit, by simpa using bitDifferent⟩
      · have tailDifferent :
            Algebra.trace (ZMod 2) Left
                (aeval leftRoot (X ^ (offset + 1) * denote rest)) ≠
              Algebra.trace (ZMod 2) Right
                (aeval rightRoot (X ^ (offset + 1) * denote rest)) := by
          intro tailEqual
          exact different (by rw [not_not.mp headDifferent, tailEqual])
        obtain ⟨index, inBounds, bit, bitDifferent⟩ :=
          inductionHypothesis (offset + 1) tailDifferent
        refine ⟨index + 1, by simp only [List.length_cons]; omega, bit, ?_⟩
        simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using
          bitDifferent

/-- Equal-degree quotient fields agree on the constant monomial, so a
    separating word-list polynomial must contain a separating positive-power
    basis monomial within its actual coefficient length. -/
theorem equal_degree_word_list_trace_difference_has_positive_monomial
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (sameDegree : left.natDegree = right.natDegree)
    (words : List Word)
    (different :
      Algebra.trace (ZMod 2) (AdjoinRoot left)
          (aeval (AdjoinRoot.root left) (denote words)) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (aeval (AdjoinRoot.root right) (denote words))) :
    ∃ index : Nat, 0 < index ∧ index < words.length ∧
      ∃ bit : Fin 128,
        Algebra.trace (ZMod 2) (AdjoinRoot left)
          (algebraMap Field (AdjoinRoot left)
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            (AdjoinRoot.root left) ^ index) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (algebraMap Field (AdjoinRoot right)
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            (AdjoinRoot.root right) ^ index) := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField
    GF128Rabin.wordToField_bijective.2
  let _ : Fintype Field := Fintype.ofFinite Field
  let _ : Finite (AdjoinRoot left) := Finite.of_injective
    (AdjoinRoot.powerBasis leftIrreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis leftIrreducible.ne_zero).basis.repr.injective
  let _ : Finite (AdjoinRoot right) := Finite.of_injective
    (AdjoinRoot.powerBasis rightIrreducible.ne_zero).basis.repr
    (AdjoinRoot.powerBasis rightIrreducible.ne_zero).basis.repr.injective
  have shiftedDifferent :
      Algebra.trace (ZMod 2) (AdjoinRoot left)
          (aeval (AdjoinRoot.root left) (X ^ 0 * denote words)) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (aeval (AdjoinRoot.root right) (X ^ 0 * denote words)) := by
    simpa using different
  obtain ⟨index, inBounds, bit, bitDifferent⟩ :=
    word_list_trace_difference_has_basis_monomial
      (AdjoinRoot.root left) (AdjoinRoot.root right) words 0 shiftedDifferent
  have positive : 0 < index := by
    by_contra notPositive
    have zero : index = 0 := by omega
    subst index
    have constantEqual := constant_trace_equal_degree left right
      leftIrreducible rightIrreducible sameDegree
      (GF128Rabin.wordToField (GF128Trace.wordBasis bit))
    apply bitDifferent
    simpa only [zero_add, pow_zero, mul_one, aeval_C] using constantEqual
  refine ⟨index, positive, inBounds, bit, ?_⟩
  simpa only [zero_add] using bitDifferent

/-- Euclidean reduction places that positive separating monomial inside the
    host's exact `range(1, size)` scan, where `size` is the modulus degree. -/
theorem reduced_seed_trace_difference_has_scanned_monomial
    (modulus seed : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (sameDegree : left.natDegree = right.natDegree)
    (different :
      Algebra.trace (ZMod 2) (AdjoinRoot left)
          (aeval (AdjoinRoot.root left)
            (denote (seedRemainderWords modulus seed modulusNonempty))) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (aeval (AdjoinRoot.root right)
            (denote (seedRemainderWords modulus seed modulusNonempty)))) :
    ∃ index : Nat,
      0 < index ∧ index < (denote modulus).natDegree ∧
      ∃ bit : Fin 128,
        Algebra.trace (ZMod 2) (AdjoinRoot left)
          (algebraMap Field (AdjoinRoot left)
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            (AdjoinRoot.root left) ^ index) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (algebraMap Field (AdjoinRoot right)
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            (AdjoinRoot.root right) ^ index) := by
  obtain ⟨index, positive, inRemainder, bit, separates⟩ :=
    equal_degree_word_list_trace_difference_has_positive_monomial
      left right leftIrreducible rightIrreducible sameDegree
      (seedRemainderWords modulus seed modulusNonempty) different
  have remainderShort := (divideWords_correct seed modulus modulusNonempty).2
  have modulusLength : (trimWords modulus).length =
      (denote modulus).natDegree + 1 := by
    rw [canonical_length_eq_degree_add_one modulus modulusNonempty,
      denote_trimWords]
  have inScan : index < (denote modulus).natDegree := by
    simp only [seedRemainderWords] at inRemainder
    omega
  exact ⟨index, positive, inScan, bit, separates⟩

/-- Distinct equal-degree irreducible components of a word-list modulus are
    separated by an actual coefficient-monomial position in the finite host
    scan: positive power below the modulus degree, and one of 128 bits. -/
theorem scanned_basis_monomial_separates_equal_degree_components
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (rightNotDividesLeft : ¬ right ∣ left)
    (leftDivides : left ∣ denote modulus)
    (rightDivides : right ∣ denote modulus)
    (sameDegree : left.natDegree = right.natDegree) :
    ∃ index : Nat,
      0 < index ∧ index < (denote modulus).natDegree ∧
      ∃ bit : Fin 128,
        Algebra.trace (ZMod 2) (AdjoinRoot left)
          (algebraMap Field (AdjoinRoot left)
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            (AdjoinRoot.root left) ^ index) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (algebraMap Field (AdjoinRoot right)
            (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) *
            (AdjoinRoot.root right) ^ index) := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  obtain ⟨polynomial, leftZero, rightNonzero⟩ :=
    polynomial_seed_separates_irreducible_components left right
      leftIrreducible rightIrreducible rightNotDividesLeft
  obtain ⟨seed, represents⟩ := denote_surjective polynomial
  have leftRoot : aeval (AdjoinRoot.root left) (denote modulus) = 0 := by
    obtain ⟨quotient, equation⟩ := leftDivides
    rw [equation, map_mul]
    simp
  have rightRoot : aeval (AdjoinRoot.root right) (denote modulus) = 0 := by
    obtain ⟨quotient, equation⟩ := rightDivides
    rw [equation, map_mul]
    simp
  have reducedLeft :
      Algebra.trace (ZMod 2) (AdjoinRoot left)
        (aeval (AdjoinRoot.root left)
          (denote (seedRemainderWords modulus seed modulusNonempty))) = 0 := by
    rw [seedRemainderWords_aeval_at_root modulus seed modulusNonempty
      (AdjoinRoot.root left) leftRoot, represents]
    exact leftZero
  have reducedRight :
      Algebra.trace (ZMod 2) (AdjoinRoot right)
        (aeval (AdjoinRoot.root right)
          (denote (seedRemainderWords modulus seed modulusNonempty))) ≠ 0 := by
    rw [seedRemainderWords_aeval_at_root modulus seed modulusNonempty
      (AdjoinRoot.root right) rightRoot, represents]
    exact rightNonzero
  have different :
      Algebra.trace (ZMod 2) (AdjoinRoot left)
          (aeval (AdjoinRoot.root left)
            (denote (seedRemainderWords modulus seed modulusNonempty))) ≠
        Algebra.trace (ZMod 2) (AdjoinRoot right)
          (aeval (AdjoinRoot.root right)
            (denote (seedRemainderWords modulus seed modulusNonempty))) := by
    rw [reducedLeft]
    exact Ne.symm reducedRight
  exact reduced_seed_trace_difference_has_scanned_monomial
    modulus seed modulusNonempty left right leftIrreducible rightIrreducible
    sameDegree different

/-- The precise `(0,) * power + (1 << bit,)` seed shape of both host EDF
    implementations, expressed recursively for an executable word list. -/
def basisMonomialWords : Nat → Fin 128 → List Word
  | 0, bit => [GF128Trace.wordBasis bit]
  | power + 1, bit => 0 :: basisMonomialWords power bit

theorem basisMonomialWords_eq_replicate (power : Nat) (bit : Fin 128) :
    basisMonomialWords power bit =
      List.replicate power 0 ++ [GF128Trace.wordBasis bit] := by
  induction power with
  | zero => rfl
  | succ power inductionHypothesis =>
      simp [basisMonomialWords, inductionHypothesis, List.replicate_succ]

theorem denote_basisMonomialWords (power : Nat) (bit : Fin 128) :
    denote (basisMonomialWords power bit) =
      C (GF128Rabin.wordToField (GF128Trace.wordBasis bit)) * X ^ power := by
  induction power with
  | zero => simp [basisMonomialWords, denote]
  | succ power inductionHypothesis =>
      have zero : GF128Rabin.wordToField 0 = 0 :=
        (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
      rw [basisMonomialWords, denote, zero, map_zero, zero_add,
        inductionHypothesis, pow_succ]
      ring

private theorem monic_gcd_proper_of_separated_component_roots
    (modulus trace : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (retained omitted : Polynomial Field)
    (retainedIrreducible : Irreducible retained)
    (omittedIrreducible : Irreducible omitted)
    (retainedDivides : retained ∣ denote modulus)
    (omittedDivides : omitted ∣ denote modulus)
    (retainedZero : aeval (AdjoinRoot.root retained) (denote trace) = 0)
    (omittedNonzero : aeval (AdjoinRoot.root omitted) (denote trace) ≠ 0) :
    let split := monicGcdWords modulus trace
    0 < (denote split).natDegree ∧
      (denote split).natDegree < (denote modulus).natDegree := by
  let _ : Fact (Irreducible retained) := ⟨retainedIrreducible⟩
  let _ : Fact (Irreducible omitted) := ⟨omittedIrreducible⟩
  let _ : _root_.Field (AdjoinRoot retained) := inferInstance
  let _ : _root_.Field (AdjoinRoot omitted) := inferInstance
  let split := monicGcdWords modulus trace
  have retainedDividesTrace : retained ∣ denote trace := by
    apply (AdjoinRoot.mk_eq_zero).mp
    simpa only [AdjoinRoot.aeval_eq] using retainedZero
  have omittedNotDividesTrace : ¬ omitted ∣ denote trace := by
    intro divides
    apply omittedNonzero
    rw [AdjoinRoot.aeval_eq]
    exact (AdjoinRoot.mk_eq_zero).mpr divides
  have contract := monicGcdWords_universal modulus trace
  have splitDivides : denote split ∣ denote modulus := contract.1
  have splitDividesTrace : denote split ∣ denote trace := contract.2.1
  have retainedDividesSplit : retained ∣ denote split :=
    contract.2.2 retained retainedDivides retainedDividesTrace
  have modulusNonzero : denote modulus ≠ 0 :=
    denote_nonzero_of_trim_nonempty modulus modulusNonempty
  have splitNonzero : denote split ≠ 0 :=
    ne_zero_of_dvd_ne_zero modulusNonzero splitDivides
  have positive : 0 < (denote split).natDegree := by
    have bound := Polynomial.natDegree_le_of_dvd retainedDividesSplit splitNonzero
    exact lt_of_lt_of_le retainedIrreducible.natDegree_pos bound
  have strict : (denote split).natDegree < (denote modulus).natDegree := by
    by_contra notLess
    have reverse : (denote modulus).natDegree ≤ (denote split).natDegree :=
      Nat.le_of_not_gt notLess
    have associated := Polynomial.associated_of_dvd_of_natDegree_le
      splitDivides modulusNonzero reverse
    have modulusDividesSplit : denote modulus ∣ denote split := associated.dvd'
    exact omittedNotDividesTrace
      ((omittedDivides.trans modulusDividesSplit).trans splitDividesTrace)
  exact ⟨positive, strict⟩

/-- One seed in the host's exact finite coefficient-monomial enumeration makes
    the executable trace loop evaluate to opposite binary values in the two
    irreducible quotient fields. -/
theorem scanned_trace_loop_separates_equal_degree_components
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (rightNotDividesLeft : ¬ right ∣ left)
    (leftDivides : left ∣ denote modulus)
    (rightDivides : right ∣ denote modulus)
    (sameDegree : left.natDegree = right.natDegree) :
    ∃ power : Nat, 0 < power ∧ power < (denote modulus).natDegree ∧
      ∃ bit : Fin 128,
        let trace := traceModWords modulus (basisMonomialWords power bit)
          modulusNonempty (128 * left.natDegree)
        (aeval (AdjoinRoot.root left) (denote trace) = 0 ∧
          aeval (AdjoinRoot.root right) (denote trace) = 1) ∨
        (aeval (AdjoinRoot.root left) (denote trace) = 1 ∧
          aeval (AdjoinRoot.root right) (denote trace) = 0) := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  obtain ⟨power, positive, inScan, bit, separates⟩ :=
    scanned_basis_monomial_separates_equal_degree_components modulus
      modulusNonempty left right leftIrreducible rightIrreducible
      rightNotDividesLeft leftDivides rightDivides sameDegree
  let seed := basisMonomialWords power bit
  let trace := traceModWords modulus seed modulusNonempty (128 * left.natDegree)
  let leftBit : ZMod 2 := Algebra.trace (ZMod 2) (AdjoinRoot left)
    (aeval (AdjoinRoot.root left) (denote seed))
  let rightBit : ZMod 2 := Algebra.trace (ZMod 2) (AdjoinRoot right)
    (aeval (AdjoinRoot.root right) (denote seed))
  have leftEvaluation : aeval (AdjoinRoot.root left) (denote trace) =
      algebraMap (ZMod 2) (AdjoinRoot left) leftBit := by
    exact traceModWords_at_irreducible_factor modulus seed modulusNonempty
      left leftIrreducible leftDivides
  have rightEvaluation : aeval (AdjoinRoot.root right) (denote trace) =
      algebraMap (ZMod 2) (AdjoinRoot right) rightBit := by
    dsimp only [trace]
    rw [sameDegree]
    exact traceModWords_at_irreducible_factor modulus seed modulusNonempty
      right rightIrreducible rightDivides
  have bitDifference : leftBit ≠ rightBit := by
    dsimp only [leftBit, rightBit, seed]
    rw [denote_basisMonomialWords]
    simpa only [map_mul, map_pow, aeval_C, aeval_X] using separates
  refine ⟨power, positive, inScan, bit, ?_⟩
  change (aeval (AdjoinRoot.root left) (denote trace) = 0 ∧
      aeval (AdjoinRoot.root right) (denote trace) = 1) ∨
    (aeval (AdjoinRoot.root left) (denote trace) = 1 ∧
      aeval (AdjoinRoot.root right) (denote trace) = 0)
  rcases zmod2_binary leftBit with leftZero | leftOne <;>
    rcases zmod2_binary rightBit with rightZero | rightOne
  · exact False.elim (bitDifference (leftZero.trans rightZero.symm))
  · left
    rw [leftEvaluation, rightEvaluation, leftZero, rightOne, map_zero, map_one]
    exact ⟨rfl, rfl⟩
  · right
    rw [leftEvaluation, rightEvaluation, leftOne, rightZero, map_one, map_zero]
    exact ⟨rfl, rfl⟩
  · exact False.elim (bitDifference (leftOne.trans rightOne.symm))

/-- The complete deterministic higher-degree EDF trace fallback contains a
    seed whose exact executable word-list gcd is a proper nonconstant factor.
    This discharges the finite-scan existence obligation for two distinct
    irreducible components of the same degree. -/
theorem scanned_trace_loop_has_proper_gcd
    (modulus : List Word) (modulusNonempty : trimWords modulus ≠ [])
    (left right : Polynomial Field)
    (leftIrreducible : Irreducible left)
    (rightIrreducible : Irreducible right)
    (rightNotDividesLeft : ¬ right ∣ left)
    (leftDivides : left ∣ denote modulus)
    (rightDivides : right ∣ denote modulus)
    (sameDegree : left.natDegree = right.natDegree) :
    ∃ power : Nat, 0 < power ∧ power < (denote modulus).natDegree ∧
      ∃ bit : Fin 128,
        let split := monicGcdWords modulus
          (traceModWords modulus (basisMonomialWords power bit)
            modulusNonempty (128 * left.natDegree))
        0 < (denote split).natDegree ∧
          (denote split).natDegree < (denote modulus).natDegree := by
  let _ : Fact (Irreducible left) := ⟨leftIrreducible⟩
  let _ : Fact (Irreducible right) := ⟨rightIrreducible⟩
  let _ : _root_.Field (AdjoinRoot left) := inferInstance
  let _ : _root_.Field (AdjoinRoot right) := inferInstance
  obtain ⟨power, positive, inScan, bit, values⟩ :=
    scanned_trace_loop_separates_equal_degree_components modulus
      modulusNonempty left right leftIrreducible rightIrreducible
      rightNotDividesLeft leftDivides rightDivides sameDegree
  let trace := traceModWords modulus (basisMonomialWords power bit)
    modulusNonempty (128 * left.natDegree)
  refine ⟨power, positive, inScan, bit, ?_⟩
  change 0 < (denote (monicGcdWords modulus trace)).natDegree ∧
    (denote (monicGcdWords modulus trace)).natDegree <
      (denote modulus).natDegree
  rcases values with ⟨leftZero, rightOne⟩ | ⟨leftOne, rightZero⟩
  · apply monic_gcd_proper_of_separated_component_roots modulus trace
      modulusNonempty left right leftIrreducible rightIrreducible
      leftDivides rightDivides leftZero
    rw [rightOne]
    exact one_ne_zero
  · apply monic_gcd_proper_of_separated_component_roots modulus trace
      modulusNonempty right left rightIrreducible leftIrreducible
      rightDivides leftDivides rightZero
    rw [leftOne]
    exact one_ne_zero

end Cryptopals.GF128WordTrace
