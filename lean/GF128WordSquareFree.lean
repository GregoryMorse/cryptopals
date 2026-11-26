import Mathlib.Algebra.Polynomial.Derivative
import Mathlib.Algebra.CharP.Two
import Mathlib.RingTheory.EuclideanDomain
import Mathlib.FieldTheory.Separable
import Mathlib.FieldTheory.Perfect
import Mathlib.RingTheory.Polynomial.Radical
import GF128WordGCD

/-! The characteristic-two derivative used by square-free decomposition. -/
namespace Cryptopals.GF128WordSquareFree

open Polynomial
open GF128WordPolynomial
open GF128WordDivision
open GF128WordGCD
open UniqueFactorizationMonoid EuclideanDomain

set_option maxRecDepth 10000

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

/-- The host loops keep coefficients at odd original indices, shifting them
    one place down, and put zero at every other resulting index. -/
def rawDerivative : List Word → List Word
  | [] => []
  | [_] => []
  | _ :: odd :: rest => odd :: 0 :: rawDerivative rest

def derivativeWords (value : List Word) : List Word :=
  trimWords (rawDerivative value)

private theorem derivative_X_sq_mul (p : Polynomial Field) :
    derivative (X ^ 2 * p) = X ^ 2 * derivative p := by
  have twoZero : (2 : Field) = 0 := CharTwo.two_eq_zero
  rw [derivative_mul, derivative_X_pow]
  simp [twoZero]

theorem denote_rawDerivative (value : List Word) :
    denote (rawDerivative value) = derivative (denote value) := by
  match value with
  | [] => simp [rawDerivative, denote]
  | [coefficient] => simp [rawDerivative, denote, derivative_C]
  | first :: odd :: rest =>
      have inductionHypothesis := denote_rawDerivative rest
      have zeroWord : GF128Rabin.wordToField (0 : Word) = 0 :=
        (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
      rw [rawDerivative, denote, denote, zeroWord, map_zero, zero_add,
        inductionHypothesis]
      have decomposition : denote (first :: odd :: rest) =
          C (GF128Rabin.wordToField first) +
            C (GF128Rabin.wordToField odd) * X + X ^ 2 * denote rest := by
        simp only [denote]
        ring
      rw [decomposition, derivative_add, derivative_add, derivative_C,
        derivative_C_mul_X, derivative_X_sq_mul]
      ring
  termination_by value.length

theorem denote_derivativeWords (value : List Word) :
    denote (derivativeWords value) = derivative (denote value) := by
  rw [derivativeWords, denote_trimWords, denote_rawDerivative]

def oddCoefficientsZero : List Word → Prop
  | [] => True
  | [_] => True
  | _ :: odd :: rest => odd = 0 ∧ oddCoefficientsZero rest

private theorem trimWords_cons_empty_iff (head : Word) (tail : List Word) :
    trimWords (head :: tail) = [] ↔ head = 0 ∧ trimWords tail = [] := by
  simp [trimWords]

/-- The executable derivative is empty precisely when every odd-index
    coefficient vanishes, the precondition for the inseparable square root. -/
theorem derivativeWords_empty_iff_oddCoefficientsZero (value : List Word) :
    derivativeWords value = [] ↔ oddCoefficientsZero value := by
  match value with
  | [] => simp [derivativeWords, rawDerivative, oddCoefficientsZero, trimWords]
  | [_] => simp [derivativeWords, rawDerivative, oddCoefficientsZero, trimWords]
  | _ :: odd :: rest =>
      change (trimWords (odd :: 0 :: rawDerivative rest) = []) ↔
        odd = 0 ∧ oddCoefficientsZero rest
      rw [trimWords_cons_empty_iff, trimWords_cons_empty_iff]
      simp only [true_and]
      exact and_congr_right fun _ =>
        derivativeWords_empty_iff_oddCoefficientsZero rest
  termination_by value.length

/-- Drop every odd coefficient and apply the 127-squaring field square root
    to each coefficient at an even position. -/
def squareRootWords : List Word → List Word
  | [] => []
  | [even] => [GF128Bit.squareIter 127 even]
  | even :: _ :: rest => GF128Bit.squareIter 127 even :: squareRootWords rest

private theorem field_squareRoot_correct (value : Word) :
    GF128Rabin.wordToField (GF128Bit.squareIter 127 value) ^ 2 =
      GF128Rabin.wordToField value := by
  have correct := congrArg GF128Rabin.wordToField (GF128Rabin.square_root_correct value)
  rw [GF128Rabin.word_multiply_refines_field] at correct
  simpa only [pow_two] using correct

theorem squareRootWords_square (value : List Word)
    (oddZero : oddCoefficientsZero value) :
    denote (squareRootWords value) ^ 2 = denote value := by
  match value with
  | [] => simp [squareRootWords, denote]
  | [even] =>
      simp only [squareRootWords, denote, mul_zero, add_zero]
      rw [← map_pow, field_squareRoot_correct]
  | even :: odd :: rest =>
      obtain ⟨oddEq, restOddZero⟩ := oddZero
      have inductionHypothesis := squareRootWords_square rest restOddZero
      have zeroWord : GF128Rabin.wordToField (0 : Word) = 0 :=
        (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
      have left : denote (squareRootWords (even :: odd :: rest)) ^ 2 =
          C (GF128Rabin.wordToField even) + X ^ 2 * denote rest := by
        rw [squareRootWords, denote, CharTwo.add_sq, mul_pow,
          ← map_pow, field_squareRoot_correct, inductionHypothesis]
      rw [left, oddEq]
      simp only [denote, zeroWord, map_zero, zero_add]
      ring
  termination_by value.length

theorem squareRootWords_square_of_derivative_empty (value : List Word)
    (derivativeEmpty : derivativeWords value = []) :
    denote (squareRootWords value) ^ 2 = denote value :=
  squareRootWords_square value
    ((derivativeWords_empty_iff_oddCoefficientsZero value).mp derivativeEmpty)

theorem squareRootWords_trim_nonempty (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (oddZero : oddCoefficientsZero value) :
    trimWords (squareRootWords value) ≠ [] := by
  intro rootEmpty
  have rootZero : denote (squareRootWords value) = 0 := by
    rw [← denote_trimWords, rootEmpty]
    rfl
  have valueZero : denote value = 0 := by
    rw [← squareRootWords_square value oddZero, rootZero]
    norm_num
  exact (denote_nonzero_of_trim_nonempty value valueNonempty) valueZero

theorem squareRootWords_degree_half (value : List Word)
    (oddZero : oddCoefficientsZero value) :
    (denote value).natDegree =
      2 * (denote (squareRootWords value)).natDegree := by
  rw [← squareRootWords_square value oddZero, Polynomial.natDegree_pow]

private theorem field_square_eq_one_implies_one (coefficient : Field)
    (squareOne : coefficient ^ 2 = 1) : coefficient = 1 := by
  have twoZero : (2 : Field) = 0 := CharTwo.two_eq_zero
  have differenceSquare : (coefficient - 1) ^ 2 = 0 := by
    calc
      (coefficient - 1) ^ 2 = coefficient ^ 2 - 2 * coefficient + 1 := by ring
      _ = 0 := by simp [squareOne, twoZero, one_add_one_eq_two]
  have differenceZero : coefficient - 1 = 0 := by
    have productZero : (coefficient - 1) * (coefficient - 1) = 0 := by
      simpa only [pow_two] using differenceSquare
    exact (mul_eq_zero.mp productZero).elim id id
  exact sub_eq_zero.mp differenceZero

theorem squareRootWords_monic (value : List Word)
    (oddZero : oddCoefficientsZero value)
    (valueMonic : (denote value).Monic) :
    (denote (squareRootWords value)).Monic := by
  have leadingSquare :
      (denote (squareRootWords value)).leadingCoeff ^ 2 = 1 := by
    have equation := congrArg Polynomial.leadingCoeff
      (squareRootWords_square value oddZero)
    rw [Polynomial.leadingCoeff_pow] at equation
    exact equation.trans valueMonic
  exact field_square_eq_one_implies_one _ leadingSquare

/-- The checked inseparable recursion has a strictly smaller coefficient
    list whenever its input is nonconstant. -/
theorem squareRootWords_length_strict (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (oddZero : oddCoefficientsZero value)
    (degreePositive : 0 < (denote value).natDegree) :
    (trimWords (squareRootWords value)).length < (trimWords value).length := by
  have rootNonempty := squareRootWords_trim_nonempty value valueNonempty oddZero
  have rootLength := canonical_length_eq_degree_add_one
    (squareRootWords value) rootNonempty
  have valueLength := canonical_length_eq_degree_add_one value valueNonempty
  rw [denote_trimWords] at rootLength valueLength
  have half := squareRootWords_degree_half value oddZero
  omega

/-- The repeated part at the start of square-free decomposition. -/
def repeatedPartWords (value : List Word) : List Word :=
  monicGcdWords value (derivativeWords value)

theorem repeatedPart_divides_value (value : List Word) :
    denote (repeatedPartWords value) ∣ denote value :=
  (monicGcdWords_universal value (derivativeWords value)).1

theorem repeatedPart_divides_derivative (value : List Word) :
    denote (repeatedPartWords value) ∣ derivative (denote value) := by
  simpa only [repeatedPartWords, denote_derivativeWords] using
    (monicGcdWords_universal value (derivativeWords value)).2.1

theorem repeatedPart_nonempty (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    repeatedPartWords value ≠ [] :=
  monicGcdWords_nonempty_of_left value (derivativeWords value) valueNonempty

theorem repeatedPart_trim_nonempty (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    trimWords (repeatedPartWords value) ≠ [] :=
  monicGcdWords_trim_nonempty_of_left value (derivativeWords value) valueNonempty

def remainingWords (value : List Word)
    (valueNonempty : trimWords value ≠ []) : List Word :=
  (divideWords value (repeatedPartWords value)
    (repeatedPart_trim_nonempty value valueNonempty)).1

theorem remainingWords_exact (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    denote (repeatedPartWords value) * denote (remainingWords value valueNonempty) =
      denote value := by
  exact (divideWords_exact_of_dvd value (repeatedPartWords value)
    (repeatedPart_trim_nonempty value valueNonempty)
    (repeatedPart_divides_value value)).2

theorem remainingWords_trim_nonempty (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    trimWords (remainingWords value valueNonempty) ≠ [] := by
  apply trimWords_nonempty_of_denote_nonzero
  intro remainingZero
  have equation := remainingWords_exact value valueNonempty
  rw [remainingZero, mul_zero] at equation
  exact (denote_nonzero_of_trim_nonempty value valueNonempty) equation.symm

theorem remainingWords_monic (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    (denote (remainingWords value valueNonempty)).Monic :=
  divideWords_monic_of_dvd value (repeatedPartWords value)
    (repeatedPart_trim_nonempty value valueNonempty)
    (repeatedPart_divides_value value)
    (monicGcdWords_is_monic value (derivativeWords value)
      (repeatedPart_nonempty value valueNonempty)) valueMonic

/-- The gcd quotient divides the radical because `divRadical f` divides both
    `f` and `f'`. Thus the first Yun remaining polynomial is square-free. -/
theorem remainingWords_squarefree (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    Squarefree (denote (remainingWords value valueNonempty)) := by
  let polynomial := denote value
  let divisor := divRadical polynomial
  have polynomialNonzero : polynomial ≠ 0 :=
    denote_nonzero_of_trim_nonempty value valueNonempty
  have divisorNonzero : divisor ≠ 0 := divRadical_ne_zero polynomialNonzero
  have divisorCommon : divisor ∣ denote (repeatedPartWords value) :=
    (monicGcdWords_universal value (derivativeWords value)).2.2 divisor
      (divRadical_dvd_self polynomial)
      (by simpa only [denote_derivativeWords] using
        divRadical_dvd_derivative polynomial)
  obtain ⟨quotient, quotientEquation⟩ := divisorCommon
  have radicalEquation : radical polynomial =
      quotient * denote (remainingWords value valueNonempty) := by
    apply mul_left_cancel₀ divisorNonzero
    calc
      divisor * radical polynomial = polynomial := by
        rw [mul_comm]
        exact radical_mul_divRadical
      _ = divisor * (quotient * denote (remainingWords value valueNonempty)) := by
        change denote value = _
        rw [← remainingWords_exact value valueNonempty, quotientEquation]
        ring
  have dividesRadical : denote (remainingWords value valueNonempty) ∣
      radical polynomial := ⟨quotient, by rw [radicalEquation]; ring⟩
  exact squarefree_radical.squarefree_of_dvd dividesRadical

/-- The derivative divisibility invariant at the start of Yun extraction. -/
theorem initial_repeated_derivative_dvd (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    denote (repeatedPartWords value) ∣
      denote (remainingWords value valueNonempty) *
        derivative (denote (repeatedPartWords value)) := by
  have derivativeDivides := repeatedPart_divides_derivative value
  have valueEquation := remainingWords_exact value valueNonempty
  have derivativeEquation : derivative (denote value) =
      derivative (denote (repeatedPartWords value)) *
        denote (remainingWords value valueNonempty) +
      denote (repeatedPartWords value) *
        derivative (denote (remainingWords value valueNonempty)) := by
    rw [← valueEquation, derivative_mul]
  rw [derivativeEquation] at derivativeDivides
  have firstDivides := dvd_sub derivativeDivides
    (dvd_mul_right (denote (repeatedPartWords value))
      (derivative (denote (remainingWords value valueNonempty))))
  simpa only [add_sub_cancel_right, mul_comm] using firstDivides

def sharedWords (remaining repeated : List Word) : List Word :=
  monicGcdWords remaining repeated

theorem sharedWords_trim_nonempty (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) :
    trimWords (sharedWords remaining repeated) ≠ [] :=
  monicGcdWords_trim_nonempty_of_left remaining repeated remainingNonempty

def layerWords (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) : List Word :=
  (divideWords remaining (sharedWords remaining repeated)
    (sharedWords_trim_nonempty remaining repeated remainingNonempty)).1

def reducedRepeatedWords (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) : List Word :=
  (divideWords repeated (sharedWords remaining repeated)
    (sharedWords_trim_nonempty remaining repeated remainingNonempty)).1

theorem layerWords_exact (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) :
    denote (sharedWords remaining repeated) *
      denote (layerWords remaining repeated remainingNonempty) =
        denote remaining := by
  exact (divideWords_exact_of_dvd remaining (sharedWords remaining repeated)
    (sharedWords_trim_nonempty remaining repeated remainingNonempty)
    (monicGcdWords_universal remaining repeated).1).2

theorem sharedWords_squarefree (remaining repeated : List Word)
    (remainingSquarefree : Squarefree (denote remaining)) :
    Squarefree (denote (sharedWords remaining repeated)) :=
  remainingSquarefree.squarefree_of_dvd
    (monicGcdWords_universal remaining repeated).1

theorem layerWords_squarefree (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ [])
    (remainingSquarefree : Squarefree (denote remaining)) :
    Squarefree (denote (layerWords remaining repeated remainingNonempty)) := by
  apply remainingSquarefree.squarefree_of_dvd
  refine ⟨denote (sharedWords remaining repeated), ?_⟩
  rw [← layerWords_exact remaining repeated remainingNonempty]
  ring

theorem layerWords_trim_nonempty (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) :
    trimWords (layerWords remaining repeated remainingNonempty) ≠ [] := by
  apply trimWords_nonempty_of_denote_nonzero
  intro layerZero
  have equation := layerWords_exact remaining repeated remainingNonempty
  rw [layerZero, mul_zero] at equation
  exact (denote_nonzero_of_trim_nonempty remaining remainingNonempty) equation.symm

theorem layerWords_monic (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ [])
    (remainingMonic : (denote remaining).Monic) :
    (denote (layerWords remaining repeated remainingNonempty)).Monic :=
  divideWords_monic_of_dvd remaining (sharedWords remaining repeated)
    (sharedWords_trim_nonempty remaining repeated remainingNonempty)
    (monicGcdWords_universal remaining repeated).1
    (monicGcdWords_is_monic remaining repeated
      (monicGcdWords_nonempty_of_left remaining repeated remainingNonempty))
    remainingMonic

theorem reducedRepeatedWords_exact (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) :
    denote (sharedWords remaining repeated) *
      denote (reducedRepeatedWords remaining repeated remainingNonempty) =
        denote repeated := by
  exact (divideWords_exact_of_dvd repeated (sharedWords remaining repeated)
    (sharedWords_trim_nonempty remaining repeated remainingNonempty)
    (monicGcdWords_universal remaining repeated).2.1).2

theorem reducedRepeatedWords_monic (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ [])
    (repeatedMonic : (denote repeated).Monic) :
    (denote (reducedRepeatedWords remaining repeated remainingNonempty)).Monic :=
  divideWords_monic_of_dvd repeated (sharedWords remaining repeated)
    (sharedWords_trim_nonempty remaining repeated remainingNonempty)
    (monicGcdWords_universal remaining repeated).2.1
    (monicGcdWords_is_monic remaining repeated
      (monicGcdWords_nonempty_of_left remaining repeated remainingNonempty))
    repeatedMonic

/-- Yun's multiplicity-layer invariant: after emitting `layer` at exponent
    `multiplicity`, the shared part becomes the next remaining polynomial. -/
theorem multiplicity_step_identity (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) (multiplicity : Nat) :
    denote remaining ^ multiplicity * denote repeated =
      denote (layerWords remaining repeated remainingNonempty) ^ multiplicity *
        denote (sharedWords remaining repeated) ^ (multiplicity + 1) *
          denote (reducedRepeatedWords remaining repeated remainingNonempty) := by
  have remainingEquation := layerWords_exact remaining repeated remainingNonempty
  have repeatedEquation := reducedRepeatedWords_exact remaining repeated remainingNonempty
  calc
    denote remaining ^ multiplicity * denote repeated =
        (denote (sharedWords remaining repeated) *
          denote (layerWords remaining repeated remainingNonempty)) ^ multiplicity *
          (denote (sharedWords remaining repeated) *
            denote (reducedRepeatedWords remaining repeated remainingNonempty)) := by
              rw [remainingEquation, repeatedEquation]
    _ = _ := by
      rw [mul_pow, pow_succ]
      ac_rfl

/-- The combined polynomial degree strictly falls after a Yun step whenever
    the current remaining factor is nonconstant. This is the termination
    measure for the extraction loop, independent of whether its gcd shrinks. -/
theorem multiplicity_step_measure_strict (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ [])
    (repeatedNonempty : trimWords repeated ≠ [])
    (remainingDegreePositive : 0 < (denote remaining).natDegree) :
    (denote (sharedWords remaining repeated) *
      denote (reducedRepeatedWords remaining repeated remainingNonempty)).natDegree <
        (denote remaining * denote repeated).natDegree := by
  rw [reducedRepeatedWords_exact]
  rw [Polynomial.natDegree_mul
    (denote_nonzero_of_trim_nonempty remaining remainingNonempty)
    (denote_nonzero_of_trim_nonempty repeated repeatedNonempty)]
  omega

theorem reducedRepeatedWords_trim_nonempty (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ [])
    (repeatedNonempty : trimWords repeated ≠ []) :
    trimWords (reducedRepeatedWords remaining repeated remainingNonempty) ≠ [] := by
  apply trimWords_nonempty_of_denote_nonzero
  intro reducedZero
  have equation := reducedRepeatedWords_exact remaining repeated remainingNonempty
  rw [reducedZero, mul_zero] at equation
  exact (denote_nonzero_of_trim_nonempty repeated repeatedNonempty) equation.symm

/-- Dividing both inputs by their monic gcd leaves coprime quotient parts. -/
theorem yunLayer_reduced_coprime (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ []) :
    IsCoprime (denote (layerWords remaining repeated remainingNonempty))
      (denote (reducedRepeatedWords remaining repeated remainingNonempty)) := by
  have sharedNonempty := sharedWords_trim_nonempty remaining repeated remainingNonempty
  have sharedNonzero := denote_nonzero_of_trim_nonempty
    (sharedWords remaining repeated) sharedNonempty
  have layerNonzero := denote_nonzero_of_trim_nonempty
    (layerWords remaining repeated remainingNonempty)
    (layerWords_trim_nonempty remaining repeated remainingNonempty)
  apply EuclideanDomain.isCoprime_of_dvd
  · intro bothZero
    exact layerNonzero bothZero.1
  · intro factor notUnit factorNonzero factorDividesLayer factorDividesReduced
    have dividesRemaining :
        factor * denote (sharedWords remaining repeated) ∣ denote remaining := by
      obtain ⟨quotient, quotientEq⟩ := factorDividesLayer
      refine ⟨quotient, ?_⟩
      rw [← layerWords_exact remaining repeated remainingNonempty, quotientEq]
      ring
    have dividesRepeated :
        factor * denote (sharedWords remaining repeated) ∣ denote repeated := by
      obtain ⟨quotient, quotientEq⟩ := factorDividesReduced
      refine ⟨quotient, ?_⟩
      rw [← reducedRepeatedWords_exact remaining repeated remainingNonempty, quotientEq]
      ring
    have dividesShared :
        factor * denote (sharedWords remaining repeated) ∣
          denote (sharedWords remaining repeated) :=
      (monicGcdWords_universal remaining repeated).2.2 _
        dividesRemaining dividesRepeated
    obtain ⟨quotient, quotientEq⟩ := dividesShared
    have factorUnit : IsUnit factor := by
      have oneEquation : (1 : Polynomial Field) = factor * quotient := by
        apply mul_left_cancel₀ sharedNonzero
        calc
          denote (sharedWords remaining repeated) * 1 =
              denote (sharedWords remaining repeated) := by ring
          _ = (factor * denote (sharedWords remaining repeated)) * quotient := quotientEq
          _ = denote (sharedWords remaining repeated) * (factor * quotient) := by ring
      exact isUnit_iff_dvd_one.mpr ⟨quotient, oneEquation⟩
    exact notUnit factorUnit

/-- The derivative divisibility relation survives one Yun extraction step. -/
theorem yunStep_derivative_invariant (remaining repeated : List Word)
    (remainingNonempty : trimWords remaining ≠ [])
    (invariant : denote repeated ∣
      denote remaining * derivative (denote repeated)) :
    denote (reducedRepeatedWords remaining repeated remainingNonempty) ∣
      denote (sharedWords remaining repeated) *
        derivative (denote (reducedRepeatedWords remaining repeated
          remainingNonempty)) := by
  let shared := denote (sharedWords remaining repeated)
  let layer := denote (layerWords remaining repeated remainingNonempty)
  let reduced := denote (reducedRepeatedWords remaining repeated remainingNonempty)
  have sharedNonzero : shared ≠ 0 :=
    denote_nonzero_of_trim_nonempty _
      (sharedWords_trim_nonempty remaining repeated remainingNonempty)
  have remainingEquation : shared * layer = denote remaining :=
    layerWords_exact remaining repeated remainingNonempty
  have repeatedEquation : shared * reduced = denote repeated :=
    reducedRepeatedWords_exact remaining repeated remainingNonempty
  have coprime : IsCoprime layer reduced :=
    yunLayer_reduced_coprime remaining repeated remainingNonempty
  have oldInvariant := invariant
  rw [← remainingEquation, ← repeatedEquation, derivative_mul] at oldInvariant
  obtain ⟨quotient, quotientEquation⟩ := oldInvariant
  have reducedDividesBig :
      reduced ∣ layer *
        (derivative shared * reduced + shared * derivative reduced) := by
    refine ⟨quotient, ?_⟩
    apply mul_left_cancel₀ sharedNonzero
    calc
      shared * (layer * (derivative shared * reduced + shared * derivative reduced)) =
          (shared * layer) *
            (derivative shared * reduced + shared * derivative reduced) := by ring
      _ = (shared * reduced) * quotient := quotientEquation
      _ = shared * (reduced * quotient) := by ring
  have reducedDividesFirst : reduced ∣ layer * (derivative shared * reduced) := by
    refine ⟨layer * derivative shared, ?_⟩
    ring
  have reducedDividesSecond : reduced ∣ layer * (shared * derivative reduced) := by
    convert dvd_sub reducedDividesBig reducedDividesFirst using 1; ring
  have reducedDividesReordered :
      reduced ∣ (shared * derivative reduced) * layer := by
    simpa only [mul_comm, mul_left_comm, mul_assoc] using reducedDividesSecond
  exact coprime.symm.dvd_of_dvd_mul_right reducedDividesReordered

/-- A square-free extraction state carries the nonzero preconditions required
    by both exact divisions, along with the current multiplicity. -/
structure YunState where
  remaining : List Word
  repeated : List Word
  multiplicity : Nat
  remainingNonempty : trimWords remaining ≠ []
  repeatedNonempty : trimWords repeated ≠ []

def yunLayer (state : YunState) : List Word :=
  layerWords state.remaining state.repeated state.remainingNonempty

def yunStep (state : YunState) : YunState :=
  let shared := sharedWords state.remaining state.repeated
  let reduced := (divideWords state.repeated shared
    (sharedWords_trim_nonempty state.remaining state.repeated
      state.remainingNonempty)).1
  { remaining := shared
    repeated := reduced
    multiplicity := state.multiplicity + 1
    remainingNonempty := sharedWords_trim_nonempty state.remaining state.repeated
      state.remainingNonempty
    repeatedNonempty := reducedRepeatedWords_trim_nonempty state.remaining
      state.repeated state.remainingNonempty state.repeatedNonempty }

private theorem yunStep_remaining_canonical (state : YunState) :
    trimWords (yunStep state).remaining = (yunStep state).remaining :=
  monicGcdWords_canonical state.remaining state.repeated

private theorem yunStep_repeated_canonical (state : YunState) :
    trimWords (yunStep state).repeated = (yunStep state).repeated :=
  (divideWords_canonical state.repeated
    (sharedWords state.remaining state.repeated)
    (sharedWords_trim_nonempty state.remaining state.repeated
      state.remainingNonempty)).1

theorem yunStep_monic (state : YunState)
    (_remainingMonic : (denote state.remaining).Monic)
    (repeatedMonic : (denote state.repeated).Monic) :
    (denote (yunStep state).remaining).Monic ∧
      (denote (yunStep state).repeated).Monic := by
  constructor
  · exact monicGcdWords_is_monic state.remaining state.repeated
      (monicGcdWords_nonempty_of_left state.remaining state.repeated
        state.remainingNonempty)
  · exact reducedRepeatedWords_monic state.remaining state.repeated
      state.remainingNonempty repeatedMonic

theorem yunStep_derivative_dvd (state : YunState)
    (invariant : denote state.repeated ∣
      denote state.remaining * derivative (denote state.repeated)) :
    denote (yunStep state).repeated ∣
      denote (yunStep state).remaining *
        derivative (denote (yunStep state).repeated) :=
  yunStep_derivative_invariant state.remaining state.repeated
    state.remainingNonempty invariant

theorem yunStep_remaining_squarefree (state : YunState)
    (remainingSquarefree : Squarefree (denote state.remaining)) :
    Squarefree (denote (yunStep state).remaining) :=
  sharedWords_squarefree state.remaining state.repeated remainingSquarefree

def yunMeasure (state : YunState) : Nat :=
  (trimWords state.remaining).length + (trimWords state.repeated).length

private theorem normalized_length (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (trimWords value).length = (denote value).natDegree + 1 := by
  simpa only [denote_trimWords] using
    canonical_length_eq_degree_add_one value nonempty

theorem yunStep_measure_strict (state : YunState)
    (remainingDegreePositive : 0 < (denote state.remaining).natDegree) :
    yunMeasure (yunStep state) < yunMeasure state := by
  have sharedNonempty := sharedWords_trim_nonempty state.remaining state.repeated
    state.remainingNonempty
  have reducedNonempty := reducedRepeatedWords_trim_nonempty state.remaining
    state.repeated state.remainingNonempty state.repeatedNonempty
  have sharedDegree := normalized_length
    (sharedWords state.remaining state.repeated) sharedNonempty
  have reducedDegree := normalized_length
    (reducedRepeatedWords state.remaining state.repeated state.remainingNonempty)
    reducedNonempty
  have remainingDegree := normalized_length state.remaining state.remainingNonempty
  have repeatedDegree := normalized_length state.repeated state.repeatedNonempty
  have nextDegree :
      (denote (sharedWords state.remaining state.repeated)).natDegree +
        (denote (reducedRepeatedWords state.remaining state.repeated
          state.remainingNonempty)).natDegree =
          (denote state.repeated).natDegree := by
    rw [← Polynomial.natDegree_mul
      (denote_nonzero_of_trim_nonempty _ sharedNonempty)
      (denote_nonzero_of_trim_nonempty _ reducedNonempty),
      reducedRepeatedWords_exact]
  have lengthDrop :
      (trimWords (sharedWords state.remaining state.repeated)).length +
        (trimWords (reducedRepeatedWords state.remaining state.repeated
          state.remainingNonempty)).length <
            (trimWords state.remaining).length +
              (trimWords state.repeated).length := by omega
  simpa only [yunMeasure, yunStep, reducedRepeatedWords] using lengthDrop

/-- Executable Yun multiplicity layers. The termination measure is the
    normalized total list length, which strictly falls at each iteration. The
    constant terminal state is retained for the inseparable square-root phase. -/
def yunLoop (state : YunState) : List (List Word × Nat) × YunState := by
  if h : (trimWords state.remaining).length ≤ 1 then
    exact ([], state)
  else
    let result := yunLoop (yunStep state)
    if yunLayer state = [1] then
      exact result
    else
      exact ((yunLayer state, state.multiplicity) :: result.1, result.2)
  termination_by yunMeasure state
  decreasing_by
    apply yunStep_measure_strict
    have lengthEq := normalized_length state.remaining state.remainingNonempty
    omega

theorem yunLoop_terminal_constant (state : YunState) :
    (trimWords (yunLoop state).2.remaining).length ≤ 1 := by
  rw [yunLoop]
  split_ifs with h
  · simpa using h
  · exact yunLoop_terminal_constant (yunStep state)
  · exact yunLoop_terminal_constant (yunStep state)
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_terminal_remaining_canonical (state : YunState)
    (remainingCanonical : trimWords state.remaining = state.remaining) :
    trimWords (yunLoop state).2.remaining = (yunLoop state).2.remaining := by
  rw [yunLoop]
  split_ifs with h unit
  · exact remainingCanonical
  · exact yunLoop_terminal_remaining_canonical (yunStep state)
      (yunStep_remaining_canonical state)
  · exact yunLoop_terminal_remaining_canonical (yunStep state)
      (yunStep_remaining_canonical state)
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_terminal_repeated_canonical (state : YunState)
    (repeatedCanonical : trimWords state.repeated = state.repeated) :
    trimWords (yunLoop state).2.repeated = (yunLoop state).2.repeated := by
  rw [yunLoop]
  split_ifs with h unit
  · exact repeatedCanonical
  · exact yunLoop_terminal_repeated_canonical (yunStep state)
      (yunStep_repeated_canonical state)
  · exact yunLoop_terminal_repeated_canonical (yunStep state)
      (yunStep_repeated_canonical state)
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_terminal_monic (state : YunState)
    (remainingMonic : (denote state.remaining).Monic)
    (repeatedMonic : (denote state.repeated).Monic) :
    (denote (yunLoop state).2.remaining).Monic ∧
      (denote (yunLoop state).2.repeated).Monic := by
  rw [yunLoop]
  split_ifs with h unit
  · exact ⟨remainingMonic, repeatedMonic⟩
  · exact yunLoop_terminal_monic (yunStep state)
      (yunStep_monic state remainingMonic repeatedMonic).1
      (yunStep_monic state remainingMonic repeatedMonic).2
  · exact yunLoop_terminal_monic (yunStep state)
      (yunStep_monic state remainingMonic repeatedMonic).1
      (yunStep_monic state remainingMonic repeatedMonic).2
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_terminal_derivative_dvd (state : YunState)
    (invariant : denote state.repeated ∣
      denote state.remaining * derivative (denote state.repeated)) :
    denote (yunLoop state).2.repeated ∣
      denote (yunLoop state).2.remaining *
        derivative (denote (yunLoop state).2.repeated) := by
  rw [yunLoop]
  split_ifs with h unit
  · exact invariant
  · exact yunLoop_terminal_derivative_dvd (yunStep state)
      (yunStep_derivative_dvd state invariant)
  · exact yunLoop_terminal_derivative_dvd (yunStep state)
      (yunStep_derivative_dvd state invariant)
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_terminal_one (state : YunState)
    (remainingMonic : (denote state.remaining).Monic)
    (repeatedMonic : (denote state.repeated).Monic) :
    denote (yunLoop state).2.remaining = 1 := by
  have lengthBound := yunLoop_terminal_constant state
  have lengthEq := normalized_length (yunLoop state).2.remaining
    (yunLoop state).2.remainingNonempty
  have degreeZero : (denote (yunLoop state).2.remaining).natDegree = 0 := by omega
  have finalMonic := (yunLoop_terminal_monic state remainingMonic repeatedMonic).1
  exact finalMonic.natDegree_eq_zero.mp degreeZero

theorem yunLoop_no_unit_layers (state : YunState) :
    ∀ entry ∈ (yunLoop state).1, entry.1 ≠ [1] := by
  rw [yunLoop]
  split_ifs with h unit
  · simp
  · exact yunLoop_no_unit_layers (yunStep state)
  · intro entry member
    simp only [List.mem_cons] at member
    rcases member with first | later
    · simpa [first] using unit
    · exact yunLoop_no_unit_layers (yunStep state) entry later
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_layers_nonempty (state : YunState) :
    ∀ entry ∈ (yunLoop state).1, trimWords entry.1 ≠ [] := by
  rw [yunLoop]
  split_ifs with h unit
  · simp
  · exact yunLoop_layers_nonempty (yunStep state)
  · intro entry member
    simp only [List.mem_cons] at member
    rcases member with first | later
    · simpa [first, yunLayer] using layerWords_trim_nonempty
        state.remaining state.repeated state.remainingNonempty
    · exact yunLoop_layers_nonempty (yunStep state) entry later
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_layers_monic (state : YunState)
    (remainingMonic : (denote state.remaining).Monic)
    (repeatedMonic : (denote state.repeated).Monic) :
    ∀ entry ∈ (yunLoop state).1, (denote entry.1).Monic := by
  rw [yunLoop]
  split_ifs with h unit
  · simp
  · have nextMonic := yunStep_monic state remainingMonic repeatedMonic
    exact yunLoop_layers_monic (yunStep state) nextMonic.1 nextMonic.2
  · intro entry member
    simp only [List.mem_cons] at member
    rcases member with first | later
    · simpa [first, yunLayer] using layerWords_monic
        state.remaining state.repeated state.remainingNonempty remainingMonic
    · have nextMonic := yunStep_monic state remainingMonic repeatedMonic
      exact yunLoop_layers_monic (yunStep state) nextMonic.1 nextMonic.2
        entry later
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

/-- Every emitted Yun layer inherits square-freeness from the initial
    radical divisor; the next remaining polynomial is its gcd divisor. -/
theorem yunLoop_layers_squarefree (state : YunState)
    (remainingSquarefree : Squarefree (denote state.remaining)) :
    ∀ entry ∈ (yunLoop state).1, Squarefree (denote entry.1) := by
  rw [yunLoop]
  split_ifs with h unit
  · simp
  · exact yunLoop_layers_squarefree (yunStep state)
      (yunStep_remaining_squarefree state remainingSquarefree)
  · intro entry member
    simp only [List.mem_cons] at member
    rcases member with first | later
    · simpa [first, yunLayer] using
        layerWords_squarefree state.remaining state.repeated
          state.remainingNonempty remainingSquarefree
    · exact yunLoop_layers_squarefree (yunStep state)
        (yunStep_remaining_squarefree state remainingSquarefree) entry later
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

noncomputable def yunProduct : List (List Word × Nat) → Polynomial Field
  | [] => 1
  | (factor, multiplicity) :: rest =>
      denote factor ^ multiplicity * yunProduct rest

theorem yunProduct_append (front back : List (List Word × Nat)) :
    yunProduct (front ++ back) = yunProduct front * yunProduct back := by
  induction front with
  | nil => simp [yunProduct]
  | cons entry rest inductionHypothesis =>
      obtain ⟨factor, multiplicity⟩ := entry
      simp only [List.cons_append, yunProduct, inductionHypothesis]
      ring

theorem yunProduct_double (layers : List (List Word × Nat)) :
    yunProduct (layers.map (fun entry => (entry.1, 2 * entry.2))) =
      yunProduct layers ^ 2 := by
  induction layers with
  | nil => simp [yunProduct]
  | cons entry rest inductionHypothesis =>
      obtain ⟨factor, multiplicity⟩ := entry
      simp only [List.map_cons, yunProduct, inductionHypothesis]
      rw [mul_pow, pow_mul]
      congr 1
      calc
        (denote factor ^ 2) ^ multiplicity =
            denote factor ^ (2 * multiplicity) := by rw [pow_mul]
        _ = denote factor ^ (multiplicity * 2) := by congr 1; omega
        _ = (denote factor ^ multiplicity) ^ 2 := by rw [pow_mul]

private theorem denote_unitWords : denote ([1] : List Word) = 1 := by
  simp only [denote, mul_zero, add_zero]
  rw [GF128Rabin.wordToField_one, map_one]

private theorem trimWords_eq_unit_of_denote_eq_one (value : List Word)
    (valueOne : denote value = 1) : trimWords value = [1] := by
  have nonempty : trimWords value ≠ [] :=
    trimWords_nonempty_of_denote_nonzero value (by rw [valueOne]; exact one_ne_zero)
  have length : (trimWords value).length = 1 := by
    have lengthEq := normalized_length value nonempty
    rw [valueOne] at lengthEq
    simpa using lengthEq
  have trimmedOne : denote (trimWords value) = 1 := by
    rw [denote_trimWords, valueOne]
  cases actual : trimWords value with
  | nil => exact False.elim (nonempty actual)
  | cons head tail =>
      cases tail with
      | nil =>
          have encodedOne : GF128Rabin.wordToField head = 1 := by
            have equation : denote [head] = 1 := by simpa [actual] using trimmedOne
            have evaluated := congrArg (Polynomial.eval (0 : Field)) equation
            simpa [denote] using evaluated
          have headOne : head = 1 := GF128Rabin.wordToField_injective
            (encodedOne.trans GF128Rabin.wordToField_one.symm)
          simp [headOne]
      | cons second rest => simp [actual] at length

private theorem yunLayer_canonical (state : YunState) :
    trimWords (yunLayer state) = yunLayer state :=
  (divideWords_canonical state.remaining
    (sharedWords state.remaining state.repeated)
    (sharedWords_trim_nonempty state.remaining state.repeated
      state.remainingNonempty)).1

theorem yunLoop_layers_canonical (state : YunState) :
    ∀ entry ∈ (yunLoop state).1, trimWords entry.1 = entry.1 := by
  rw [yunLoop]
  split_ifs with h unit
  · simp
  · exact yunLoop_layers_canonical (yunStep state)
  · intro entry member
    simp only [List.mem_cons] at member
    rcases member with first | later
    · simpa [first] using yunLayer_canonical state
    · exact yunLoop_layers_canonical (yunStep state) entry later
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

/-- No emitted Yun layer has degree zero: a monic constant layer would be
    `[1]`, which the executable loop deliberately omits. -/
theorem yunLoop_layers_degree_positive (state : YunState)
    (remainingMonic : (denote state.remaining).Monic)
    (repeatedMonic : (denote state.repeated).Monic) :
    ∀ entry ∈ (yunLoop state).1, 0 < (denote entry.1).natDegree := by
  intro entry member
  have layerMonic := yunLoop_layers_monic state remainingMonic repeatedMonic
    entry member
  have layerNotUnit := yunLoop_no_unit_layers state entry member
  have layerCanonical := yunLoop_layers_canonical state entry member
  by_contra notPositive
  have degreeZero : (denote entry.1).natDegree = 0 := by omega
  have polynomialOne := layerMonic.natDegree_eq_zero.mp degreeZero
  exact layerNotUnit (layerCanonical.symm.trans
    (trimWords_eq_unit_of_denote_eq_one entry.1 polynomialOne))

theorem yunLoop_layers_multiplicity_positive (state : YunState)
    (multiplicityPositive : 0 < state.multiplicity) :
    ∀ entry ∈ (yunLoop state).1, 0 < entry.2 := by
  rw [yunLoop]
  split_ifs with h unit
  · simp
  · exact yunLoop_layers_multiplicity_positive (yunStep state)
      (by simpa only [yunStep] using Nat.zero_lt_succ state.multiplicity)
  · intro entry member
    simp only [List.mem_cons] at member
    rcases member with first | later
    · simpa [first] using multiplicityPositive
    · exact yunLoop_layers_multiplicity_positive (yunStep state)
        (by simpa only [yunStep] using Nat.zero_lt_succ state.multiplicity)
        entry later
  termination_by yunMeasure state
  decreasing_by
    all_goals
      apply yunStep_measure_strict
      have lengthEq := normalized_length state.remaining state.remainingNonempty
      omega

theorem yunLoop_terminal_unit_words (state : YunState)
    (remainingMonic : (denote state.remaining).Monic)
    (repeatedMonic : (denote state.repeated).Monic) :
    trimWords (yunLoop state).2.remaining = [1] :=
  trimWords_eq_unit_of_denote_eq_one _
    (yunLoop_terminal_one state remainingMonic repeatedMonic)

/-- Every emitted layer contributes its stated multiplicity, and the terminal
    state retains exactly the residual polynomial for the square-root phase. -/
theorem yunLoop_reconstruction (state : YunState) :
    denote state.remaining ^ state.multiplicity * denote state.repeated =
      yunProduct (yunLoop state).1 *
        denote (yunLoop state).2.remaining ^ (yunLoop state).2.multiplicity *
          denote (yunLoop state).2.repeated := by
  by_cases h : (trimWords state.remaining).length ≤ 1
  · simp [yunLoop, h, yunProduct]
  · have ih := yunLoop_reconstruction (yunStep state)
    have step := multiplicity_step_identity state.remaining state.repeated
      state.remainingNonempty state.multiplicity
    by_cases unit : yunLayer state = [1]
    · rw [yunLoop]
      simp only [dite_eq_right h, dite_eq_left unit]
      have layerUnit : denote (yunLayer state) = 1 := by
        rw [unit]
        exact denote_unitWords
      calc
        denote state.remaining ^ state.multiplicity * denote state.repeated =
            denote (yunLayer state) ^ state.multiplicity *
              (denote (yunStep state).remaining ^ (yunStep state).multiplicity *
                denote (yunStep state).repeated) := by
                  rw [step]
                  dsimp [yunLayer, yunStep, reducedRepeatedWords]
                  ring
        _ = _ := by rw [layerUnit]; simpa using ih
    · rw [yunLoop]
      simp only [dite_eq_right h, dite_eq_right unit, yunProduct]
      rw [step]
      calc
        _ = denote (yunLayer state) ^ state.multiplicity *
              (denote (yunStep state).remaining ^ (yunStep state).multiplicity *
                denote (yunStep state).repeated) := by
              dsimp [yunLayer, yunStep, reducedRepeatedWords]
              ring
        _ = _ := by rw [ih]; ring
  termination_by yunMeasure state
  decreasing_by
    apply yunStep_measure_strict
    have lengthEq := normalized_length state.remaining state.remainingNonempty
    omega

def yunInitial (value : List Word)
    (valueNonempty : trimWords value ≠ []) : YunState :=
  let repeated := repeatedPartWords value
  let remaining := (divideWords value repeated
    (repeatedPart_trim_nonempty value valueNonempty)).1
  { remaining := remaining
    repeated := repeated
    multiplicity := 1
    remainingNonempty := remainingWords_trim_nonempty value valueNonempty
    repeatedNonempty := repeatedPart_trim_nonempty value valueNonempty }

private theorem yunInitial_remaining_canonical (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    trimWords (yunInitial value valueNonempty).remaining =
      (yunInitial value valueNonempty).remaining :=
  (divideWords_canonical value (repeatedPartWords value)
    (repeatedPart_trim_nonempty value valueNonempty)).1

private theorem yunInitial_repeated_canonical (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    trimWords (yunInitial value valueNonempty).repeated =
      (yunInitial value valueNonempty).repeated := by
  exact monicGcdWords_canonical value (derivativeWords value)

theorem yunInitial_monic (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    (denote (yunInitial value valueNonempty).remaining).Monic ∧
      (denote (yunInitial value valueNonempty).repeated).Monic := by
  exact ⟨remainingWords_monic value valueNonempty valueMonic,
    monicGcdWords_is_monic value (derivativeWords value)
      (repeatedPart_nonempty value valueNonempty)⟩

theorem yunInitial_terminal_unit_words (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    trimWords (yunLoop (yunInitial value valueNonempty)).2.remaining = [1] := by
  have initialMonic := yunInitial_monic value valueNonempty valueMonic
  exact yunLoop_terminal_unit_words (yunInitial value valueNonempty)
    initialMonic.1 initialMonic.2

theorem yunInitial_terminal_exact_unit_words (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    (yunLoop (yunInitial value valueNonempty)).2.remaining = [1] := by
  have canonical := yunLoop_terminal_remaining_canonical
    (yunInitial value valueNonempty)
    (yunInitial_remaining_canonical value valueNonempty)
  exact canonical.symm.trans
    (yunInitial_terminal_unit_words value valueNonempty valueMonic)

theorem yunInitial_terminal_derivative_zero (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    derivative (denote (yunLoop (yunInitial value valueNonempty)).2.repeated) = 0 := by
  have invariant := yunLoop_terminal_derivative_dvd
    (yunInitial value valueNonempty)
    (initial_repeated_derivative_dvd value valueNonempty)
  have finalUnit := yunInitial_terminal_exact_unit_words value
    valueNonempty valueMonic
  rw [finalUnit, denote_unitWords, one_mul] at invariant
  have repeatedNonzero := denote_nonzero_of_trim_nonempty
    (yunLoop (yunInitial value valueNonempty)).2.repeated
    (yunLoop (yunInitial value valueNonempty)).2.repeatedNonempty
  exact Polynomial.eq_zero_of_dvd_of_degree_lt invariant
    (Polynomial.degree_derivative_lt repeatedNonzero)

/-- The executable branch guard always passes for a monic input. -/
theorem yunInitial_terminal_derivativeWords_empty (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    derivativeWords (yunLoop (yunInitial value valueNonempty)).2.repeated = [] := by
  have polynomialZero := yunInitial_terminal_derivative_zero value
    valueNonempty valueMonic
  have encodedZero :
      denote (derivativeWords
        (yunLoop (yunInitial value valueNonempty)).2.repeated) = 0 := by
    rw [denote_derivativeWords, polynomialZero]
  have canonical :
      trimWords (derivativeWords
        (yunLoop (yunInitial value valueNonempty)).2.repeated) =
          derivativeWords (yunLoop (yunInitial value valueNonempty)).2.repeated := by
    simp only [derivativeWords, trimWords_idempotent]
  by_contra notEmpty
  have nonzero := denote_nonzero_of_trim_nonempty
    (derivativeWords (yunLoop (yunInitial value valueNonempty)).2.repeated)
    (by rw [canonical]; exact notEmpty)
  exact nonzero encodedZero

theorem yunInitial_reconstruction (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    denote value =
      yunProduct (yunLoop (yunInitial value valueNonempty)).1 *
        denote (yunLoop (yunInitial value valueNonempty)).2.remaining ^
          (yunLoop (yunInitial value valueNonempty)).2.multiplicity *
          denote (yunLoop (yunInitial value valueNonempty)).2.repeated := by
  have initial := remainingWords_exact value valueNonempty
  have reconstruction := yunLoop_reconstruction (yunInitial value valueNonempty)
  change denote (remainingWords value valueNonempty) ^ 1 *
      denote (repeatedPartWords value) = _ at reconstruction
  calc
    denote value = denote (remainingWords value valueNonempty) ^ 1 *
        denote (repeatedPartWords value) := by
          rw [pow_one, mul_comm]
          exact initial.symm
    _ = _ := reconstruction

theorem yunInitial_monic_reconstruction (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    denote value =
      yunProduct (yunLoop (yunInitial value valueNonempty)).1 *
        denote (yunLoop (yunInitial value valueNonempty)).2.repeated := by
  have initialMonic := yunInitial_monic value valueNonempty valueMonic
  have finalOne := yunLoop_terminal_one (yunInitial value valueNonempty)
    initialMonic.1 initialMonic.2
  simpa only [finalOne, one_pow, mul_one] using
    yunInitial_reconstruction value valueNonempty

theorem yunInitial_terminal_repeated_dvd (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    denote (yunLoop (yunInitial value valueNonempty)).2.repeated ∣
      denote value := by
  refine ⟨yunProduct (yunLoop (yunInitial value valueNonempty)).1, ?_⟩
  rw [yunInitial_monic_reconstruction value valueNonempty valueMonic]
  ac_rfl

theorem yunInitial_terminal_repeated_degree_le (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    (denote (yunLoop (yunInitial value valueNonempty)).2.repeated).natDegree ≤
      (denote value).natDegree :=
  Polynomial.natDegree_le_of_dvd
    (yunInitial_terminal_repeated_dvd value valueNonempty valueMonic)
    (denote_nonzero_of_trim_nonempty value valueNonempty)

theorem yunInitial_terminal_repeated_degree_positive (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (notUnit : (yunLoop (yunInitial value valueNonempty)).2.repeated ≠ [1]) :
    0 < (denote (yunLoop (yunInitial value valueNonempty)).2.repeated).natDegree := by
  have initialMonic := yunInitial_monic value valueNonempty valueMonic
  have finalMonic := (yunLoop_terminal_monic (yunInitial value valueNonempty)
    initialMonic.1 initialMonic.2).2
  have canonical := yunLoop_terminal_repeated_canonical
    (yunInitial value valueNonempty)
    (yunInitial_repeated_canonical value valueNonempty)
  by_contra notPositive
  have degreeZero :
      (denote (yunLoop (yunInitial value valueNonempty)).2.repeated).natDegree = 0 := by
    omega
  have polynomialOne := finalMonic.natDegree_eq_zero.mp degreeZero
  have normalizedUnit := trimWords_eq_unit_of_denote_eq_one _ polynomialOne
  exact notUnit (canonical.symm.trans normalizedUnit)

/-- The checked inseparable recursive call is smaller than the original
    monic input, including the case where the Yun loop emitted no layers. -/
theorem yunInitial_squareRoot_length_strict (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (notUnit : (yunLoop (yunInitial value valueNonempty)).2.repeated ≠ [1])
    (oddZero : oddCoefficientsZero
      (yunLoop (yunInitial value valueNonempty)).2.repeated) :
    (trimWords (squareRootWords
      (yunLoop (yunInitial value valueNonempty)).2.repeated)).length <
        (trimWords value).length := by
  let terminal := (yunLoop (yunInitial value valueNonempty)).2
  have localStrict := squareRootWords_length_strict terminal.repeated
    terminal.repeatedNonempty oddZero
    (yunInitial_terminal_repeated_degree_positive value valueNonempty
      valueMonic notUnit)
  have degreeLe := yunInitial_terminal_repeated_degree_le value
    valueNonempty valueMonic
  have terminalLength := normalized_length terminal.repeated terminal.repeatedNonempty
  have valueLength := normalized_length value valueNonempty
  dsimp [terminal] at localStrict terminalLength
  omega

theorem yunInitial_squareRoot_monic (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (oddZero : oddCoefficientsZero
      (yunLoop (yunInitial value valueNonempty)).2.repeated) :
    (denote (trimWords (squareRootWords
      (yunLoop (yunInitial value valueNonempty)).2.repeated))).Monic := by
  have initialMonic := yunInitial_monic value valueNonempty valueMonic
  have repeatedMonic := (yunLoop_terminal_monic
    (yunInitial value valueNonempty) initialMonic.1 initialMonic.2).2
  rw [denote_trimWords]
  exact squareRootWords_monic _ oddZero repeatedMonic

/-- The characteristic-two square-free recursion, retaining the host's
    explicit failure branch if the purported inseparable remainder does not
    pass its derivative check. Every recursive call has smaller input. -/
def squareFreeChecked (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    Option (List (List Word × Nat)) := by
  let result := yunLoop (yunInitial value valueNonempty)
  if repeatedUnit : result.2.repeated = [1] then
    exact some result.1
  else if derivativeEmpty : derivativeWords result.2.repeated = [] then
    let root := trimWords (squareRootWords result.2.repeated)
    have rootNonempty : trimWords root ≠ [] := by
      dsimp [root]
      rw [trimWords_idempotent]
      exact squareRootWords_trim_nonempty result.2.repeated
        result.2.repeatedNonempty
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    have rootMonic : (denote root).Monic := by
      exact yunInitial_squareRoot_monic value valueNonempty valueMonic
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    let deeper := squareFreeChecked root rootNonempty rootMonic
    exact deeper.map fun factors =>
      result.1 ++ factors.map (fun entry => (entry.1, 2 * entry.2))
  else
    exact none
  termination_by (trimWords value).length
  decreasing_by
    simpa only [trimWords_idempotent] using
      yunInitial_squareRoot_length_strict value valueNonempty valueMonic
        repeatedUnit
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)

theorem squareFreeChecked_sound (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (computed : squareFreeChecked value valueNonempty valueMonic = some layers) :
    yunProduct layers = denote value := by
  rw [squareFreeChecked] at computed
  split_ifs at computed with repeatedUnit derivativeEmpty
  · cases computed
    have reconstruction := yunInitial_monic_reconstruction value valueNonempty valueMonic
    simpa only [repeatedUnit, denote_unitWords, mul_one] using reconstruction.symm
  · let terminal := (yunLoop (yunInitial value valueNonempty)).2
    let root := trimWords (squareRootWords terminal.repeated)
    have rootNonempty : trimWords root ≠ [] := by
      dsimp [root]
      rw [trimWords_idempotent]
      exact squareRootWords_trim_nonempty terminal.repeated
        terminal.repeatedNonempty
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    have rootMonic : (denote root).Monic :=
      yunInitial_squareRoot_monic value valueNonempty valueMonic
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    change (squareFreeChecked root rootNonempty rootMonic).map
      (fun factors => (yunLoop (yunInitial value valueNonempty)).1 ++
        factors.map (fun entry => (entry.1, 2 * entry.2))) = some layers at computed
    cases recursiveResult : squareFreeChecked root rootNonempty rootMonic with
    | none => simp [recursiveResult] at computed
    | some recursiveLayers =>
        have recursiveSound := squareFreeChecked_sound root rootNonempty rootMonic
          recursiveLayers recursiveResult
        simp only [recursiveResult, Option.map_some, Option.some.injEq] at computed
        subst layers
        have rootSquare : denote root ^ 2 = denote terminal.repeated := by
          dsimp [root]
          rw [denote_trimWords]
          exact squareRootWords_square terminal.repeated
            ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
        calc
          yunProduct ((yunLoop (yunInitial value valueNonempty)).1 ++
              recursiveLayers.map (fun entry => (entry.1, 2 * entry.2))) =
              yunProduct (yunLoop (yunInitial value valueNonempty)).1 *
                yunProduct recursiveLayers ^ 2 := by
                  rw [yunProduct_append, yunProduct_double]
          _ = yunProduct (yunLoop (yunInitial value valueNonempty)).1 *
                denote terminal.repeated := by rw [recursiveSound, rootSquare]
          _ = denote value :=
            (yunInitial_monic_reconstruction value valueNonempty valueMonic).symm
  termination_by (trimWords value).length
  decreasing_by
    simpa only [trimWords_idempotent] using
      yunInitial_squareRoot_length_strict value valueNonempty valueMonic
        repeatedUnit
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)

theorem squareFreeChecked_complete (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ∃ layers, squareFreeChecked value valueNonempty valueMonic = some layers := by
  let result := yunLoop (yunInitial value valueNonempty)
  by_cases repeatedUnit : result.2.repeated = [1]
  · refine ⟨result.1, ?_⟩
    rw [squareFreeChecked]
    simp [result, repeatedUnit]
  · have derivativeEmpty : derivativeWords result.2.repeated = [] :=
      yunInitial_terminal_derivativeWords_empty value valueNonempty valueMonic
    let root := trimWords (squareRootWords result.2.repeated)
    have rootNonempty : trimWords root ≠ [] := by
      dsimp [root]
      rw [trimWords_idempotent]
      exact squareRootWords_trim_nonempty result.2.repeated
        result.2.repeatedNonempty
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    have rootMonic : (denote root).Monic :=
      yunInitial_squareRoot_monic value valueNonempty valueMonic
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    obtain ⟨recursiveLayers, recursiveResult⟩ :=
      squareFreeChecked_complete root rootNonempty rootMonic
    refine ⟨result.1 ++ recursiveLayers.map
      (fun entry => (entry.1, 2 * entry.2)), ?_⟩
    dsimp [result] at repeatedUnit derivativeEmpty
    rw [squareFreeChecked]
    split_ifs with unitCase
    · exact False.elim (repeatedUnit unitCase)
    · change (squareFreeChecked root rootNonempty rootMonic).map
        (fun factors => result.1 ++
          factors.map (fun entry => (entry.1, 2 * entry.2))) = _
      rw [recursiveResult]
      rfl
  termination_by (trimWords value).length
  decreasing_by
    simpa only [trimWords_idempotent] using
      yunInitial_squareRoot_length_strict value valueNonempty valueMonic
        repeatedUnit
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)

theorem squareFreeChecked_total_reconstruction (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ∃ layers, squareFreeChecked value valueNonempty valueMonic = some layers ∧
      yunProduct layers = denote value := by
  obtain ⟨layers, result⟩ := squareFreeChecked_complete value
    valueNonempty valueMonic
  exact ⟨layers, result,
    squareFreeChecked_sound value valueNonempty valueMonic layers result⟩

/-- A factor certificate has monic, positive-degree factors with positive
    multiplicities. This excludes zero and unit padding in returned lists. -/
def ValidLayers (layers : List (List Word × Nat)) : Prop :=
  ∀ entry ∈ layers,
    (denote entry.1).Monic ∧ 0 < (denote entry.1).natDegree ∧ 0 < entry.2

theorem yunInitial_valid_layers (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ValidLayers (yunLoop (yunInitial value valueNonempty)).1 := by
  intro entry member
  have initialMonic := yunInitial_monic value valueNonempty valueMonic
  exact ⟨yunLoop_layers_monic _ initialMonic.1 initialMonic.2 entry member,
    yunLoop_layers_degree_positive _ initialMonic.1 initialMonic.2 entry member,
    yunLoop_layers_multiplicity_positive _ (by simp [yunInitial]) entry member⟩

theorem yunInitial_layers_squarefree (value : List Word)
    (valueNonempty : trimWords value ≠ []) :
    ∀ entry ∈ (yunLoop (yunInitial value valueNonempty)).1,
      Squarefree (denote entry.1) :=
  yunLoop_layers_squarefree (yunInitial value valueNonempty)
    (remainingWords_squarefree value valueNonempty)

theorem squareFreeChecked_valid_layers (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (computed : squareFreeChecked value valueNonempty valueMonic = some layers) :
    ValidLayers layers := by
  rw [squareFreeChecked] at computed
  split_ifs at computed with repeatedUnit derivativeEmpty
  · cases computed
    exact yunInitial_valid_layers value valueNonempty valueMonic
  · let terminal := (yunLoop (yunInitial value valueNonempty)).2
    let root := trimWords (squareRootWords terminal.repeated)
    have rootNonempty : trimWords root ≠ [] := by
      dsimp [root]
      rw [trimWords_idempotent]
      exact squareRootWords_trim_nonempty terminal.repeated
        terminal.repeatedNonempty
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    have rootMonic : (denote root).Monic :=
      yunInitial_squareRoot_monic value valueNonempty valueMonic
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    change (squareFreeChecked root rootNonempty rootMonic).map
      (fun factors => (yunLoop (yunInitial value valueNonempty)).1 ++
        factors.map (fun entry => (entry.1, 2 * entry.2))) = some layers at computed
    cases recursiveResult : squareFreeChecked root rootNonempty rootMonic with
    | none => simp [recursiveResult] at computed
    | some recursiveLayers =>
        have recursiveValid := squareFreeChecked_valid_layers root rootNonempty
          rootMonic recursiveLayers recursiveResult
        simp only [recursiveResult, Option.map_some, Option.some.injEq] at computed
        subst layers
        intro entry member
        simp only [List.mem_append] at member
        rcases member with current | later
        · exact yunInitial_valid_layers value valueNonempty valueMonic
            entry current
        · obtain ⟨source, sourceMember, equality⟩ := List.mem_map.mp later
          subst entry
          obtain ⟨monic, degreePositive, multiplicityPositive⟩ :=
            recursiveValid source sourceMember
          exact ⟨monic, degreePositive, by dsimp; omega⟩
  termination_by (trimWords value).length
  decreasing_by
    simpa only [trimWords_idempotent] using
      yunInitial_squareRoot_length_strict value valueNonempty valueMonic
        repeatedUnit
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)

theorem squareFreeChecked_layers_squarefree (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (computed : squareFreeChecked value valueNonempty valueMonic = some layers) :
    ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  rw [squareFreeChecked] at computed
  split_ifs at computed with repeatedUnit derivativeEmpty
  · cases computed
    exact yunInitial_layers_squarefree value valueNonempty
  · let terminal := (yunLoop (yunInitial value valueNonempty)).2
    let root := trimWords (squareRootWords terminal.repeated)
    have rootNonempty : trimWords root ≠ [] := by
      dsimp [root]
      rw [trimWords_idempotent]
      exact squareRootWords_trim_nonempty terminal.repeated
        terminal.repeatedNonempty
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    have rootMonic : (denote root).Monic :=
      yunInitial_squareRoot_monic value valueNonempty valueMonic
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)
    change (squareFreeChecked root rootNonempty rootMonic).map
      (fun factors => (yunLoop (yunInitial value valueNonempty)).1 ++
        factors.map (fun entry => (entry.1, 2 * entry.2))) = some layers at computed
    cases recursiveResult : squareFreeChecked root rootNonempty rootMonic with
    | none => simp [recursiveResult] at computed
    | some recursiveLayers =>
        have recursiveSquarefree := squareFreeChecked_layers_squarefree root
          rootNonempty rootMonic recursiveLayers recursiveResult
        simp only [recursiveResult, Option.map_some, Option.some.injEq] at computed
        subst layers
        intro entry member
        simp only [List.mem_append] at member
        rcases member with current | later
        · exact yunInitial_layers_squarefree value valueNonempty entry current
        · obtain ⟨source, sourceMember, equality⟩ := List.mem_map.mp later
          subst entry
          exact recursiveSquarefree source sourceMember
  termination_by (trimWords value).length
  decreasing_by
    simpa only [trimWords_idempotent] using
      yunInitial_squareRoot_length_strict value valueNonempty valueMonic
        repeatedUnit
        ((derivativeWords_empty_iff_oddCoefficientsZero _).mp derivativeEmpty)

theorem squareFreeChecked_total_valid_certificate (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ∃ layers, squareFreeChecked value valueNonempty valueMonic = some layers ∧
      yunProduct layers = denote value ∧ ValidLayers layers := by
  obtain ⟨layers, result, reconstruction⟩ :=
    squareFreeChecked_total_reconstruction value valueNonempty valueMonic
  exact ⟨layers, result, reconstruction,
    squareFreeChecked_valid_layers value valueNonempty valueMonic layers result⟩

theorem squareFreeChecked_total_squarefree_certificate (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ∃ layers, squareFreeChecked value valueNonempty valueMonic = some layers ∧
      yunProduct layers = denote value ∧ ValidLayers layers ∧
        ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  obtain ⟨layers, result, reconstruction, valid⟩ :=
    squareFreeChecked_total_valid_certificate value valueNonempty valueMonic
  exact ⟨layers, result, reconstruction, valid,
    squareFreeChecked_layers_squarefree value valueNonempty valueMonic
      layers result⟩

/-- This executable check uses the proved word-list Euclidean gcd to verify
    that a factor and its derivative have no nonunit common divisor. -/
def squareFreeLayerCertified (factor : List Word) : Bool :=
  decide (monicGcdWords factor (derivativeWords factor) = [1])

theorem squareFreeLayerCertified_sound (factor : List Word)
    (factorNonempty : trimWords factor ≠ [])
    (certified : squareFreeLayerCertified factor = true) :
    Squarefree (denote factor) := by
  have gcdUnit : monicGcdWords factor (derivativeWords factor) = [1] := by
    simpa only [squareFreeLayerCertified, decide_eq_true_eq] using certified
  have coprime : IsCoprime (denote factor) (derivative (denote factor)) := by
    apply EuclideanDomain.isCoprime_of_dvd
    · intro bothZero
      exact (denote_nonzero_of_trim_nonempty factor factorNonempty) bothZero.1
    · intro divisor notUnit divisorNonzero dividesFactor dividesDerivative
      have dividesGcd := (monicGcdWords_universal factor (derivativeWords factor)).2.2
        divisor dividesFactor (by simpa only [denote_derivativeWords] using dividesDerivative)
      rw [gcdUnit, denote_unitWords] at dividesGcd
      exact notUnit (isUnit_iff_dvd_one.mpr dividesGcd)
  exact (show (denote factor).Separable from coprime).squarefree

/-- Over this finite field the executable derivative-gcd test is complete for
    every nonzero square-free polynomial, not just sound when it accepts. -/
theorem squareFreeLayerCertified_complete (factor : List Word)
    (factorNonempty : trimWords factor ≠ [])
    (squarefree : Squarefree (denote factor)) :
    squareFreeLayerCertified factor = true := by
  let _ : Finite Field := Finite.of_surjective GF128Rabin.wordToField
    GF128Rabin.wordToField_bijective.2
  have separable : (denote factor).Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  let gcd := monicGcdWords factor (derivativeWords factor)
  have gcdNonempty : gcd ≠ [] :=
    monicGcdWords_nonempty_of_left factor (derivativeWords factor) factorNonempty
  have gcdMonic : (denote gcd).Monic :=
    monicGcdWords_is_monic factor (derivativeWords factor) gcdNonempty
  have gcdDivides := monicGcdWords_universal factor (derivativeWords factor)
  have gcdUnit : IsUnit (denote gcd) :=
    (show IsCoprime (denote factor) (derivative (denote factor)) from separable).isUnit_of_dvd'
      gcdDivides.1 (by simpa only [denote_derivativeWords] using gcdDivides.2.1)
  have gcdOne : denote gcd = 1 := gcdMonic.eq_one_of_isUnit gcdUnit
  have gcdWordsOne : gcd = [1] :=
    (monicGcdWords_canonical factor (derivativeWords factor)).symm.trans
      (trimWords_eq_unit_of_denote_eq_one gcd gcdOne)
  simp [squareFreeLayerCertified, gcd, gcdWordsOne]

theorem squareFreeLayerCertified_iff (factor : List Word)
    (factorNonempty : trimWords factor ≠ []) :
    squareFreeLayerCertified factor = true ↔ Squarefree (denote factor) :=
  ⟨squareFreeLayerCertified_sound factor factorNonempty,
    squareFreeLayerCertified_complete factor factorNonempty⟩

def squareFreeLayersCertified (layers : List (List Word × Nat)) : Bool :=
  layers.all (fun entry => squareFreeLayerCertified entry.1)

theorem squareFreeLayersCertified_sound (layers : List (List Word × Nat))
    (valid : ValidLayers layers)
    (certified : squareFreeLayersCertified layers = true) :
    ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  intro entry member
  have layerCertified : squareFreeLayerCertified entry.1 = true := by
    have allCertified : ∀ current ∈ layers,
        squareFreeLayerCertified current.1 = true := by
      simpa only [squareFreeLayersCertified, List.all_eq_true] using certified
    exact allCertified entry member
  have degreePositive := (valid entry member).2.1
  have nonzero : denote entry.1 ≠ 0 := by
    intro zero
    simp [zero] at degreePositive
  exact squareFreeLayerCertified_sound entry.1
    (trimWords_nonempty_of_denote_nonzero entry.1 nonzero) layerCertified

theorem squareFreeLayersCertified_iff (layers : List (List Word × Nat))
    (valid : ValidLayers layers) :
    squareFreeLayersCertified layers = true ↔
      ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  constructor
  · exact squareFreeLayersCertified_sound layers valid
  · intro allSquarefree
    apply List.all_eq_true.mpr
    intro entry member
    have degreePositive := (valid entry member).2.1
    have nonzero : denote entry.1 ≠ 0 := by
      intro zero
      simp [zero] at degreePositive
    exact squareFreeLayerCertified_complete entry.1
      (trimWords_nonempty_of_denote_nonzero entry.1 nonzero)
      (allSquarefree entry member)

def squareFreeCheckedCertified (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    Option (List (List Word × Nat)) :=
  match squareFreeChecked value valueNonempty valueMonic with
  | none => none
  | some layers =>
      if squareFreeLayersCertified layers then some layers else none

theorem squareFreeCheckedCertified_sound (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (certified : squareFreeCheckedCertified value valueNonempty valueMonic =
      some layers) :
    yunProduct layers = denote value ∧ ValidLayers layers ∧
      ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  unfold squareFreeCheckedCertified at certified
  cases computed : squareFreeChecked value valueNonempty valueMonic with
  | none => simp [computed] at certified
  | some initialLayers =>
      by_cases checked : squareFreeLayersCertified initialLayers = true
      · simp [computed, checked] at certified
        cases certified
        have valid := squareFreeChecked_valid_layers value valueNonempty
          valueMonic layers computed
        exact ⟨squareFreeChecked_sound value valueNonempty valueMonic
          layers computed, valid,
          squareFreeLayersCertified_sound layers valid checked⟩
      · simp [computed, checked] at certified

/-- For a known decomposition result, the last Boolean check accepts exactly
    when every emitted factor is mathematically square-free. -/
theorem squareFreeCheckedCertified_eq_some_iff (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic)
    (layers : List (List Word × Nat))
    (computed : squareFreeChecked value valueNonempty valueMonic = some layers) :
    squareFreeCheckedCertified value valueNonempty valueMonic = some layers ↔
      ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  calc
    squareFreeCheckedCertified value valueNonempty valueMonic = some layers ↔
        squareFreeLayersCertified layers = true := by
          simp [squareFreeCheckedCertified, computed]
    _ ↔ ∀ entry ∈ layers, Squarefree (denote entry.1) :=
      squareFreeLayersCertified_iff layers
        (squareFreeChecked_valid_layers value valueNonempty valueMonic
          layers computed)

/-- The derivative-gcd certification cannot reject a valid monic input: the
    radical argument proves every emitted layer square-free before checking. -/
theorem squareFreeCheckedCertified_complete (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ∃ layers, squareFreeCheckedCertified value valueNonempty valueMonic =
      some layers := by
  obtain ⟨layers, computed⟩ :=
    squareFreeChecked_complete value valueNonempty valueMonic
  refine ⟨layers, ?_⟩
  exact (squareFreeCheckedCertified_eq_some_iff value valueNonempty valueMonic
    layers computed).mpr
    (squareFreeChecked_layers_squarefree value valueNonempty valueMonic
      layers computed)

theorem squareFreeCheckedCertified_total_certificate (value : List Word)
    (valueNonempty : trimWords value ≠ [])
    (valueMonic : (denote value).Monic) :
    ∃ layers, squareFreeCheckedCertified value valueNonempty valueMonic =
      some layers ∧ yunProduct layers = denote value ∧ ValidLayers layers ∧
        ∀ entry ∈ layers, Squarefree (denote entry.1) := by
  obtain ⟨layers, certified⟩ := squareFreeCheckedCertified_complete value
    valueNonempty valueMonic
  exact ⟨layers, certified,
    squareFreeCheckedCertified_sound value valueNonempty valueMonic
      layers certified⟩

end Cryptopals.GF128WordSquareFree
