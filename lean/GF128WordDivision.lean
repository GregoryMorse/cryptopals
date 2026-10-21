import GF128WordPolynomial

/-! Algebraic invariant of the in-place GF(2^128)[X] long-division update. -/
namespace Cryptopals.GF128WordDivision

open Polynomial
open GF128WordPolynomial

set_option maxRecDepth 10000

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

private theorem polynomial_two_zero : (2 : Polynomial Field) = 0 := by
  have sourceTwoZero : (2 : Polynomial (ZMod 2)) = 0 := by
    calc
      (2 : Polynomial (ZMod 2)) = C (2 : ZMod 2) := by rfl
      _ = C 0 := by congr 1
      _ = 0 := by simp
  have fieldTwoZero : (2 : Field) = 0 := by
    have mapped := congrArg (AdjoinRoot.mk GF128Polynomial.modulus) sourceTwoZero
    simpa only [map_ofNat, map_zero] using mapped
  have mapped := congrArg (Polynomial.C : Field →+* Polynomial Field) fieldTwoZero
  simpa only [map_ofNat, map_zero] using mapped

theorem coeff_denote_of_ge (value : List Word) (index : Nat)
    (beyond : value.length ≤ index) : (denote value).coeff index = 0 := by
  induction value generalizing index with
  | nil => simp [denote]
  | cons coefficient rest inductionHypothesis =>
      cases index with
      | zero => simp at beyond
      | succ index =>
          have next : rest.length ≤ index := by simpa using beyond
          simpa [denote, coeff_add, coeff_X_mul] using inductionHypothesis index next

theorem coeff_denote_top (initial : List Word) (last : Word) :
    (denote (initial ++ [last])).coeff initial.length =
      GF128Rabin.wordToField last := by
  induction initial with
  | nil => simp [denote]
  | cons coefficient rest inductionHypothesis =>
      simpa [denote, coeff_add, coeff_X_mul] using inductionHypothesis

theorem natDegree_denote_top (initial : List Word) (last : Word)
    (lastNonzero : last ≠ 0) :
    (denote (initial ++ [last])).natDegree = initial.length := by
  apply natDegree_eq_of_le_of_coeff_ne_zero
  · apply natDegree_le_iff_coeff_eq_zero.mpr
    intro index beyond
    exact coeff_denote_of_ge _ _ (by simp only [List.length_append, List.length_singleton]; omega)
  · rw [coeff_denote_top]
    intro mappedZero
    exact lastNonzero ((GF128Rabin.wordToField_eq_zero_iff last).mp mappedZero)

theorem leadingCoeff_denote_top (initial : List Word) (last : Word)
    (lastNonzero : last ≠ 0) :
    (denote (initial ++ [last])).leadingCoeff =
      GF128Rabin.wordToField last := by
  rw [Polynomial.leadingCoeff, natDegree_denote_top initial last lastNonzero,
    coeff_denote_top]

theorem trimWords_canonical (value : List Word) :
    trimWords value = [] ∨
      ∃ initial last, trimWords value = initial ++ [last] ∧ last ≠ 0 := by
  induction value with
  | nil => exact Or.inl rfl
  | cons coefficient rest inductionHypothesis =>
      simp only [trimWords]
      split_ifs with removed
      · exact Or.inl rfl
      · rcases inductionHypothesis with empty | ⟨initial, last, top, lastNonzero⟩
        · have coefficientNonzero : coefficient ≠ 0 := by
            intro zero
            exact removed ⟨zero, empty⟩
          exact Or.inr ⟨[], coefficient, by simp [empty], coefficientNonzero⟩
        · exact Or.inr ⟨coefficient :: initial, last, by simp [top], lastNonzero⟩

theorem trimWords_append_top (initial : List Word) (last : Word)
    (lastNonzero : last ≠ 0) :
    trimWords (initial ++ [last]) = initial ++ [last] := by
  induction initial with
  | nil =>
      simp [trimWords]
      exact lastNonzero
  | cons coefficient rest inductionHypothesis =>
      simp only [List.cons_append, trimWords, inductionHypothesis]
      simp

theorem trimWords_idempotent (value : List Word) :
    trimWords (trimWords value) = trimWords value := by
  rcases trimWords_canonical value with empty | ⟨initial, last, top, lastNonzero⟩
  · rw [empty]
    rfl
  · rw [top, trimWords_append_top initial last lastNonzero]

theorem canonical_getLast_nonzero (value : List Word)
    (canonical : trimWords value = value) (nonempty : value ≠ []) :
    value.getLast nonempty ≠ 0 := by
  rcases trimWords_canonical value with empty | ⟨initial, last, top, lastNonzero⟩
  · exact False.elim (nonempty (canonical.symm.trans empty))
  · rw [canonical] at top
    subst value
    simpa only [List.getLast_append_singleton] using lastNonzero

theorem canonical_length_eq_degree_add_one (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (trimWords value).length = (denote (trimWords value)).natDegree + 1 := by
  rcases trimWords_canonical value with empty | ⟨initial, last, top, lastNonzero⟩
  · exact False.elim (nonempty empty)
  · rw [top, natDegree_denote_top initial last lastNonzero]
    simp

theorem canonical_leadingCoeff_nonzero (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (denote (trimWords value)).leadingCoeff ≠ 0 := by
  rcases trimWords_canonical value with empty | ⟨initial, last, top, lastNonzero⟩
  · exact False.elim (nonempty empty)
  · rw [top, leadingCoeff_denote_top initial last lastNonzero]
    intro mappedZero
    exact lastNonzero ((GF128Rabin.wordToField_eq_zero_iff last).mp mappedZero)

theorem denote_nonzero_of_trim_nonempty (value : List Word)
    (nonempty : trimWords value ≠ []) : denote value ≠ 0 := by
  intro valueZero
  exact canonical_leadingCoeff_nonzero value nonempty (by
    rw [denote_trimWords, valueZero, leadingCoeff_zero])

theorem trimWords_nonempty_of_denote_nonzero (value : List Word)
    (valueNonzero : denote value ≠ 0) : trimWords value ≠ [] := by
  intro empty
  exact valueNonzero (by rw [← denote_trimWords, empty]; rfl)

theorem canonical_degree_drop_shortens (old next : List Word)
    (oldCanonical : trimWords old = old) (nextCanonical : trimWords next = next)
    (oldNonempty : old ≠ [])
    (degreeDrop : (denote next).degree < (denote old).degree) :
    next.length < old.length := by
  have oldLength := canonical_length_eq_degree_add_one old
    (by simpa only [oldCanonical] using oldNonempty)
  rw [oldCanonical] at oldLength
  by_cases nextEmpty : next = []
  · simp [nextEmpty]
    exact List.length_pos_iff_ne_nil.mpr oldNonempty
  · have nextLength := canonical_length_eq_degree_add_one next
      (by simpa only [nextCanonical] using nextEmpty)
    rw [nextCanonical] at nextLength
    have nextNonzero : denote next ≠ 0 := by
      intro zero
      have top := canonical_leadingCoeff_nonzero next
        (by simpa only [nextCanonical] using nextEmpty)
      rw [nextCanonical] at top
      exact top (by rw [zero, leadingCoeff_zero])
    have degreeBound := Polynomial.natDegree_lt_natDegree nextNonzero degreeDrop
    omega

theorem canonical_degree_lt_of_length_lt (left right : List Word)
    (leftCanonical : trimWords left = left)
    (rightCanonical : trimWords right = right)
    (rightNonempty : right ≠ []) (shorter : left.length < right.length) :
    (denote left).degree < (denote right).degree := by
  have rightNonzero : denote right ≠ 0 := by
    intro zero
    have top := canonical_leadingCoeff_nonzero right
      (by simpa only [rightCanonical] using rightNonempty)
    rw [rightCanonical] at top
    exact top (by rw [zero, leadingCoeff_zero])
  by_cases leftEmpty : left = []
  · rw [leftEmpty]
    change (0 : Polynomial Field).degree < (denote right).degree
    rw [Polynomial.degree_eq_natDegree rightNonzero]
    simp
  · have leftNonzero : denote left ≠ 0 := by
      intro zero
      have top := canonical_leadingCoeff_nonzero left
        (by simpa only [leftCanonical] using leftEmpty)
      rw [leftCanonical] at top
      exact top (by rw [zero, leadingCoeff_zero])
    have leftLength := canonical_length_eq_degree_add_one left
      (by simpa only [leftCanonical] using leftEmpty)
    have rightLength := canonical_length_eq_degree_add_one right
      (by simpa only [rightCanonical] using rightNonempty)
    rw [leftCanonical] at leftLength
    rw [rightCanonical] at rightLength
    have natBound : (denote left).natDegree < (denote right).natDegree := by omega
    rw [Polynomial.degree_eq_natDegree leftNonzero,
      Polynomial.degree_eq_natDegree rightNonzero]
    exact WithBot.coe_lt_coe.mpr natBound

def remainderStep (remainder divisor : List Word) (offset : Nat)
    (coefficient : Word) : List Word :=
  trimWords (xorRow remainder offset coefficient divisor)

def quotientStep (quotient : List Word) (offset : Nat)
    (coefficient : Word) : List Word :=
    xorAt quotient offset coefficient

/-- The list operation selected by the host division loops: read the two top
    words, multiply by the divisor's inverse, XOR its shifted row, then trim. -/
def divisionStep (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) : List Word :=
  remainderStep remainder divisor (remainder.length - divisor.length)
    (GF128Bit.multiply (remainder.getLast remainderNonempty)
      (GF128Power.inverseWord (divisor.getLast divisorNonempty)))

def divisionQuotientStep (quotient remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) : List Word :=
  quotientStep quotient (remainder.length - divisor.length)
    (GF128Bit.multiply (remainder.getLast remainderNonempty)
      (GF128Power.inverseWord (divisor.getLast divisorNonempty)))

theorem divisionStep_canonical (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    trimWords (divisionStep remainder divisor remainderNonempty divisorNonempty) =
      divisionStep remainder divisor remainderNonempty divisorNonempty := by
  exact trimWords_idempotent _

theorem divisionQuotientStep_length (quotient remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ []) :
    (divisionQuotientStep quotient remainder divisor remainderNonempty divisorNonempty).length =
      quotient.length := by
  exact length_xorAt _ _ _

theorem division_step_preserves (remainder divisor quotient : List Word)
    (offset : Nat) (coefficient : Word)
    (remainderBound : offset + divisor.length ≤ remainder.length)
    (quotientBound : offset < quotient.length) :
    denote (remainderStep remainder divisor offset coefficient) +
        denote divisor * denote (quotientStep quotient offset coefficient) =
      denote remainder + denote divisor * denote quotient := by
  rw [remainderStep, quotientStep, denote_trimWords,
    denote_xorRow remainder offset coefficient divisor remainderBound,
    denote_xorAt quotient offset coefficient quotientBound]
  let change : Polynomial Field :=
    C (GF128Rabin.wordToField coefficient) * X ^ offset * denote divisor
  calc
    (denote remainder + change) +
        denote divisor * (denote quotient + C (GF128Rabin.wordToField coefficient) * X ^ offset) =
        (denote remainder + denote divisor * denote quotient) + (change + change) := by
          dsimp [change]
          ring
    _ = denote remainder + denote divisor * denote quotient := by
      rw [← two_mul change, polynomial_two_zero, zero_mul, add_zero]

theorem divisionStep_preserves (remainder divisor quotient : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ [])
    (enough : divisor.length ≤ remainder.length)
    (quotientBound : remainder.length - divisor.length < quotient.length) :
    denote (divisionStep remainder divisor remainderNonempty divisorNonempty) +
        denote divisor * denote
          (divisionQuotientStep quotient remainder divisor
            remainderNonempty divisorNonempty) =
      denote remainder + denote divisor * denote quotient := by
  have rowBound : remainder.length - divisor.length + divisor.length ≤ remainder.length := by
    omega
  exact division_step_preserves remainder divisor quotient
    (remainder.length - divisor.length)
    (GF128Bit.multiply (remainder.getLast remainderNonempty)
      (GF128Power.inverseWord (divisor.getLast divisorNonempty)))
    rowBound quotientBound

/-- Cancelling the exact leading coefficient makes one division iteration decrease degree. -/
theorem cancel_leading_strict (remainder divisor : Polynomial Field)
    (coefficient : Field) (offset : Nat)
    (remainderNonzero : remainder ≠ 0) (divisorNonzero : divisor ≠ 0)
    (offsetDegree : remainder.natDegree = divisor.natDegree + offset)
    (leading : coefficient * divisor.leadingCoeff = remainder.leadingCoeff) :
    (remainder - C coefficient * X ^ offset * divisor).degree < remainder.degree := by
  have coefficientNonzero : coefficient ≠ 0 := by
    intro zero
    simp [zero] at leading
    exact remainderNonzero (Polynomial.leadingCoeff_eq_zero.mp leading.symm)
  have degreeShift : (C coefficient * X ^ offset * divisor).degree = remainder.degree := by
    calc
      (C coefficient * X ^ offset * divisor).degree =
          (C coefficient * (divisor * X ^ offset)).degree := by congr 1; ring
      _ = (divisor * X ^ offset).degree := degree_C_mul coefficientNonzero
      _ = divisor.degree + offset := degree_mul_X_pow offset
      _ = remainder.degree := by
        rw [Polynomial.degree_eq_natDegree divisorNonzero,
          Polynomial.degree_eq_natDegree remainderNonzero, offsetDegree]
        norm_cast
  have leadingShift : (C coefficient * X ^ offset * divisor).leadingCoeff =
      remainder.leadingCoeff := by
    calc
      (C coefficient * X ^ offset * divisor).leadingCoeff =
          (C coefficient * (divisor * X ^ offset)).leadingCoeff := by congr 1; ring
      _ = coefficient * (divisor * X ^ offset).leadingCoeff := by
        exact leadingCoeff_C_mul_of_isUnit (isUnit_iff_ne_zero.mpr coefficientNonzero) _
      _ = remainder.leadingCoeff := by simpa using leading
  exact degree_sub_lt_left degreeShift.symm remainderNonzero leadingShift.symm

/-- The executable inverse supplies precisely the leading-coefficient quotient. -/
theorem leading_quotient_word (numerator denominator : Word)
    (denominatorNonzero : denominator ≠ 0) :
    GF128Rabin.wordToField
        (GF128Bit.multiply numerator (GF128Power.inverseWord denominator)) *
      GF128Rabin.wordToField denominator = GF128Rabin.wordToField numerator := by
  rw [GF128Rabin.word_multiply_refines_field,
    GF128Power.inverseWord_refines_field denominator denominatorNonzero]
  have mappedNonzero : GF128Rabin.wordToField denominator ≠ 0 :=
    fun zero => denominatorNonzero
      ((GF128Rabin.wordToField_eq_zero_iff denominator).mp zero)
  rw [mul_assoc, inv_mul_cancel₀ mappedNonzero, mul_one]

/-- The executable remainder update has strict degree descent when its leading
    word is the verified coefficient quotient. -/
theorem remainder_step_degree_strict (remainder divisor : List Word)
    (coefficient : Word) (offset : Nat)
    (inBounds : offset + divisor.length ≤ remainder.length)
    (remainderNonzero : denote remainder ≠ 0) (divisorNonzero : denote divisor ≠ 0)
    (offsetDegree : (denote remainder).natDegree = (denote divisor).natDegree + offset)
    (leading : GF128Rabin.wordToField coefficient * (denote divisor).leadingCoeff =
      (denote remainder).leadingCoeff) :
    (denote (remainderStep remainder divisor offset coefficient)).degree <
      (denote remainder).degree := by
  rw [remainderStep, denote_trimWords,
    denote_xorRow remainder offset coefficient divisor inBounds]
  let change : Polynomial Field :=
    C (GF128Rabin.wordToField coefficient) * X ^ offset * denote divisor
  have selfAddZero : change + change = 0 := by
    rw [← two_mul change, polynomial_two_zero, zero_mul]
  have addIsSub : denote remainder + change = denote remainder - change := by
    calc
      denote remainder + change = denote remainder + change - (change + change) := by
        rw [selfAddZero, sub_zero]
      _ = denote remainder - change := by ring
  change (denote remainder + change).degree < (denote remainder).degree
  rw [addIsSub]
  exact cancel_leading_strict (denote remainder) (denote divisor)
    (GF128Rabin.wordToField coefficient) offset
    remainderNonzero divisorNonzero offsetDegree leading

/-- One actual long-division iteration, using the two nonzero top words and the
    executable field inverse, strictly decreases the polynomial degree. -/
theorem concrete_remainder_step_degree_strict
    (remainderInitial divisorInitial : List Word) (remainderTop divisorTop : Word)
    (offset : Nat) (remainderTopNonzero : remainderTop ≠ 0)
    (divisorTopNonzero : divisorTop ≠ 0)
    (offsetDegree : remainderInitial.length = divisorInitial.length + offset) :
    (denote (remainderStep (remainderInitial ++ [remainderTop])
      (divisorInitial ++ [divisorTop]) offset
      (GF128Bit.multiply remainderTop (GF128Power.inverseWord divisorTop)))).degree <
      (denote (remainderInitial ++ [remainderTop])).degree := by
  have remainderNonzero : denote (remainderInitial ++ [remainderTop]) ≠ 0 := by
    intro zero
    have top := congrArg (fun p : Polynomial Field => p.coeff remainderInitial.length) zero
    rw [coeff_denote_top] at top
    simp at top
    exact remainderTopNonzero ((GF128Rabin.wordToField_eq_zero_iff remainderTop).mp top)
  have divisorNonzero : denote (divisorInitial ++ [divisorTop]) ≠ 0 := by
    intro zero
    have top := congrArg (fun p : Polynomial Field => p.coeff divisorInitial.length) zero
    rw [coeff_denote_top] at top
    simp at top
    exact divisorTopNonzero ((GF128Rabin.wordToField_eq_zero_iff divisorTop).mp top)
  apply remainder_step_degree_strict
  · simp only [List.length_append, List.length_singleton]
    omega
  · exact remainderNonzero
  · exact divisorNonzero
  · rw [natDegree_denote_top _ _ remainderTopNonzero,
      natDegree_denote_top _ _ divisorTopNonzero]
    exact offsetDegree
  · rw [leadingCoeff_denote_top _ _ divisorTopNonzero,
      leadingCoeff_denote_top _ _ remainderTopNonzero]
    exact leading_quotient_word remainderTop divisorTop divisorTopNonzero

theorem concrete_remainder_step_shortens
    (remainderInitial divisorInitial : List Word) (remainderTop divisorTop : Word)
    (offset : Nat) (remainderTopNonzero : remainderTop ≠ 0)
    (divisorTopNonzero : divisorTop ≠ 0)
    (offsetDegree : remainderInitial.length = divisorInitial.length + offset) :
    (remainderStep (remainderInitial ++ [remainderTop])
      (divisorInitial ++ [divisorTop]) offset
      (GF128Bit.multiply remainderTop (GF128Power.inverseWord divisorTop))).length <
      (remainderInitial ++ [remainderTop]).length := by
  apply canonical_degree_drop_shortens
  · exact trimWords_append_top remainderInitial remainderTop remainderTopNonzero
  · exact trimWords_idempotent _
  · simp
  · exact concrete_remainder_step_degree_strict remainderInitial divisorInitial
      remainderTop divisorTop offset remainderTopNonzero divisorTopNonzero offsetDegree

theorem divisionStep_shortens (remainder divisor : List Word)
    (remainderNonempty : remainder ≠ []) (divisorNonempty : divisor ≠ [])
    (remainderCanonical : trimWords remainder = remainder)
    (divisorCanonical : trimWords divisor = divisor)
    (enough : divisor.length ≤ remainder.length) :
    (divisionStep remainder divisor remainderNonempty divisorNonempty).length <
      remainder.length := by
  let remainderInitial := remainder.dropLast
  let divisorInitial := divisor.dropLast
  let remainderTop := remainder.getLast remainderNonempty
  let divisorTop := divisor.getLast divisorNonempty
  have remainderDecomposition : remainderInitial ++ [remainderTop] = remainder :=
    List.dropLast_append_getLast remainderNonempty
  have divisorDecomposition : divisorInitial ++ [divisorTop] = divisor :=
    List.dropLast_append_getLast divisorNonempty
  have remainderLength : remainderInitial.length + 1 = remainder.length := by
    calc
      remainderInitial.length + 1 = (remainderInitial ++ [remainderTop]).length := by simp
      _ = remainder.length := congrArg List.length remainderDecomposition
  have divisorLength : divisorInitial.length + 1 = divisor.length := by
    calc
      divisorInitial.length + 1 = (divisorInitial ++ [divisorTop]).length := by simp
      _ = divisor.length := congrArg List.length divisorDecomposition
  have offsetDegree : remainderInitial.length =
      divisorInitial.length + (remainder.length - divisor.length) := by omega
  have descent := concrete_remainder_step_shortens remainderInitial divisorInitial
    remainderTop divisorTop (remainder.length - divisor.length)
    (canonical_getLast_nonzero remainder remainderCanonical remainderNonempty)
    (canonical_getLast_nonzero divisor divisorCanonical divisorNonempty) offsetDegree
  rw [remainderDecomposition, divisorDecomposition] at descent
  exact descent

/-- Fuel equals the initial canonical dividend length. Each actual iteration
    consumes at least one unit because the remainder list shortens. -/
def divisionLoop (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word) :
    List Word × List Word :=
  match fuel with
  | 0 => (quotient, remainder)
  | fuel + 1 =>
      if enough : divisor.length ≤ remainder.length then
        have remainderNonempty : remainder ≠ [] := by
          intro empty
          have divisorPositive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        divisionLoop fuel divisor divisorNonempty
          (divisionStep remainder divisor remainderNonempty divisorNonempty)
          (divisionQuotientStep quotient remainder divisor
            remainderNonempty divisorNonempty)
      else (quotient, remainder)

theorem divisionLoop_correct (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (divisorCanonical : trimWords divisor = divisor)
    (remainder quotient : List Word)
    (remainderCanonical : trimWords remainder = remainder)
    (fuelBound : remainder.length ≤ fuel)
    (quotientCapacity : divisor.length ≤ remainder.length →
      remainder.length - divisor.length < quotient.length) :
    denote (divisionLoop fuel divisor divisorNonempty remainder quotient).2 +
        denote divisor * denote
          (divisionLoop fuel divisor divisorNonempty remainder quotient).1 =
      denote remainder + denote divisor * denote quotient ∧
    (divisionLoop fuel divisor divisorNonempty remainder quotient).2.length <
      divisor.length := by
  induction fuel generalizing remainder quotient with
  | zero =>
      have remainderEmpty : remainder = [] := by
        apply List.length_eq_zero_iff.mp
        omega
      have divisorPositive : 0 < divisor.length :=
        List.length_pos_iff_ne_nil.mpr divisorNonempty
      simp [divisionLoop, remainderEmpty, divisorPositive]
  | succ fuel inductionHypothesis =>
      by_cases enough : divisor.length ≤ remainder.length
      · have remainderNonempty : remainder ≠ [] := by
          intro empty
          have divisorPositive : 0 < divisor.length :=
            List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        let next := divisionStep remainder divisor remainderNonempty divisorNonempty
        let nextQuotient := divisionQuotientStep quotient remainder divisor
          remainderNonempty divisorNonempty
        have shorter : next.length < remainder.length :=
          divisionStep_shortens remainder divisor remainderNonempty divisorNonempty
            remainderCanonical divisorCanonical enough
        have nextFuelBound : next.length ≤ fuel := by omega
        have nextCanonical : trimWords next = next :=
          divisionStep_canonical remainder divisor remainderNonempty divisorNonempty
        have nextCapacity : divisor.length ≤ next.length →
            next.length - divisor.length < nextQuotient.length := by
          intro nextEnough
          rw [divisionQuotientStep_length]
          have oldCapacity := quotientCapacity enough
          omega
        have recursive := inductionHypothesis next nextQuotient
          nextCanonical nextFuelBound nextCapacity
        have current := divisionStep_preserves remainder divisor quotient
          remainderNonempty divisorNonempty enough (quotientCapacity enough)
        constructor
        · rw [divisionLoop, dite_eq_left enough]
          exact recursive.1.trans current
        · rw [divisionLoop, dite_eq_left enough]
          exact recursive.2
      · have tooShort : remainder.length < divisor.length := by omega
        simpa [divisionLoop, dite_eq_right enough] using
          (show denote remainder + denote divisor * denote quotient =
              denote remainder + denote divisor * denote quotient ∧
              remainder.length < divisor.length from ⟨rfl, tooShort⟩)

def quotientSize (dividend divisor : List Word) : Nat :=
  if divisor.length ≤ dividend.length then
    dividend.length - divisor.length + 1
  else 0

theorem divisionLoop_remainder_canonical (fuel : Nat) (divisor : List Word)
    (divisorNonempty : divisor ≠ []) (remainder quotient : List Word)
    (remainderCanonical : trimWords remainder = remainder) :
    trimWords (divisionLoop fuel divisor divisorNonempty remainder quotient).2 =
      (divisionLoop fuel divisor divisorNonempty remainder quotient).2 := by
  induction fuel generalizing remainder quotient with
  | zero => simpa [divisionLoop] using remainderCanonical
  | succ fuel inductionHypothesis =>
      by_cases enough : divisor.length ≤ remainder.length
      · have remainderNonempty : remainder ≠ [] := by
          intro empty
          have divisorPositive := List.length_pos_iff_ne_nil.mpr divisorNonempty
          simp only [empty, List.length_nil] at enough
          omega
        rw [divisionLoop, dite_eq_left enough]
        exact inductionHypothesis _ _
          (divisionStep_canonical remainder divisor remainderNonempty divisorNonempty)
      · simpa [divisionLoop, dite_eq_right enough] using remainderCanonical

def divideWords (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) : List Word × List Word :=
  let normalizedDividend := trimWords dividend
  let normalizedDivisor := trimWords divisor
  let quotient : List Word := List.replicate (quotientSize normalizedDividend normalizedDivisor) 0
  let result := divisionLoop normalizedDividend.length normalizedDivisor
    divisorNonempty normalizedDividend quotient
  (trimWords result.1, result.2)

theorem divideWords_correct (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    denote (divideWords dividend divisor divisorNonempty).2 +
        denote divisor * denote (divideWords dividend divisor divisorNonempty).1 =
      denote dividend ∧
    (divideWords dividend divisor divisorNonempty).2.length <
      (trimWords divisor).length := by
  let normalizedDividend := trimWords dividend
  let normalizedDivisor := trimWords divisor
  let quotient : List Word := List.replicate (quotientSize normalizedDividend normalizedDivisor) 0
  have quotientCapacity : normalizedDivisor.length ≤ normalizedDividend.length →
      normalizedDividend.length - normalizedDivisor.length < quotient.length := by
    intro enough
    simp [quotient, quotientSize, enough]
  have result := divisionLoop_correct normalizedDividend.length normalizedDivisor
    divisorNonempty (trimWords_idempotent divisor) normalizedDividend quotient
    (trimWords_idempotent dividend) le_rfl quotientCapacity
  constructor
  · have invariant := result.1
    simp only [divideWords, normalizedDividend, normalizedDivisor, quotient,
      denote_trimWords, denote_zero_replicate, mul_zero, add_zero] at invariant ⊢
    exact invariant
  · simpa only [divideWords, normalizedDividend, normalizedDivisor, quotient] using result.2

theorem divideWords_canonical (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    trimWords (divideWords dividend divisor divisorNonempty).1 =
        (divideWords dividend divisor divisorNonempty).1 ∧
    trimWords (divideWords dividend divisor divisorNonempty).2 =
        (divideWords dividend divisor divisorNonempty).2 := by
  constructor
  · simp [divideWords, trimWords_idempotent]
  · exact divisionLoop_remainder_canonical _ _ divisorNonempty _ _
      (trimWords_idempotent dividend)

theorem divideWords_degree_lt (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ []) :
    (denote (divideWords dividend divisor divisorNonempty).2).degree <
      (denote divisor).degree := by
  have canonical := divideWords_canonical dividend divisor divisorNonempty
  have bound := (divideWords_correct dividend divisor divisorNonempty).2
  have degreeBound := canonical_degree_lt_of_length_lt
    (divideWords dividend divisor divisorNonempty).2 (trimWords divisor)
    canonical.2 (trimWords_idempotent divisor) divisorNonempty bound
  simpa only [denote_trimWords] using degreeBound

theorem divideWords_exact_of_dvd (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ [])
    (divides : denote divisor ∣ denote dividend) :
    (divideWords dividend divisor divisorNonempty).2 = [] ∧
      denote divisor * denote (divideWords dividend divisor divisorNonempty).1 =
        denote dividend := by
  let remainder := (divideWords dividend divisor divisorNonempty).2
  let quotient := (divideWords dividend divisor divisorNonempty).1
  have identity := (divideWords_correct dividend divisor divisorNonempty).1
  have remainderEquation : denote remainder =
      denote dividend - denote divisor * denote quotient :=
    eq_sub_iff_add_eq.mpr identity
  have remainderDivisible : denote divisor ∣ denote remainder := by
    rw [remainderEquation]
    exact dvd_sub divides (dvd_mul_right _ _)
  have remainderZero : denote remainder = 0 :=
    Polynomial.eq_zero_of_dvd_of_degree_lt remainderDivisible
      (divideWords_degree_lt dividend divisor divisorNonempty)
  have canonical := (divideWords_canonical dividend divisor divisorNonempty).2
  change trimWords remainder = remainder at canonical
  have remainderEmpty : remainder = [] := by
    by_contra nonempty
    have top := canonical_leadingCoeff_nonzero remainder
      (by rw [canonical]; exact nonempty)
    rw [canonical] at top
    exact top (by rw [remainderZero, leadingCoeff_zero])
  constructor
  · exact remainderEmpty
  · change denote remainder + denote divisor * denote quotient = denote dividend at identity
    rw [remainderEmpty] at identity
    simpa [denote] using identity

theorem divideWords_monic_of_dvd (dividend divisor : List Word)
    (divisorNonempty : trimWords divisor ≠ [])
    (divides : denote divisor ∣ denote dividend)
    (divisorMonic : (denote divisor).Monic)
    (dividendMonic : (denote dividend).Monic) :
    (denote (divideWords dividend divisor divisorNonempty).1).Monic := by
  apply divisorMonic.of_mul_monic_left
  rw [(divideWords_exact_of_dvd dividend divisor divisorNonempty divides).2]
  exact dividendMonic

end Cryptopals.GF128WordDivision
