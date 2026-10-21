import SchoofIntBridge

/-! The source-shaped polynomial extended-Euclid loop used by both Schoof
    implementations. Arrays are low-first and reduced modulo the field prime. -/
namespace Cryptopals.SchoofInverseBridge

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTorsionRing

/-- One inverse-loop update preserves the coefficient Bézout invariant
    modulo the fixed input modulus. This uses the exact source quotient. -/
theorem coefficient_step (p : Nat) [Fact (Nat.Prime p)]
    (oldR initial oldC coefficient : List Int)
    (lead inverse : Int)
    (law : (lead : ZMod p) * (inverse : ZMod p) = 1)
    (modulus value : Polynomial (ZMod p))
    (oldInvariant : modulus ∣
      fromCoefficients (castCoefficients p oldR) -
        fromCoefficients (castCoefficients p oldC) * value)
    (currentInvariant : modulus ∣
      fromCoefficients (castCoefficients p (initial ++ [lead])) -
        fromCoefficients (castCoefficients p coefficient) * value) :
    let division := sourceDivisionResult p initial oldR lead inverse law
    let nextCoefficient := sourceIntegerDifference p oldC
      (multiplyIntegerLoops p division.1 coefficient)
    modulus ∣ fromCoefficients (castCoefficients p division.2) -
      fromCoefficients (castCoefficients p nextCoefficient) * value := by
  let division := sourceDivisionResult p initial oldR lead inverse law
  let quotient := fromCoefficients (castCoefficients p division.1)
  let remainder := fromCoefficients (castCoefficients p division.2)
  let divisor := fromCoefficients (castCoefficients p (initial ++ [lead]))
  let oldPolynomial := fromCoefficients (castCoefficients p oldR)
  let oldCoefficient := fromCoefficients (castCoefficients p oldC)
  let currentCoefficient := fromCoefficients (castCoefficients p coefficient)
  let nextCoefficient := sourceIntegerDifference p oldC
    (multiplyIntegerLoops p division.1 coefficient)
  have reconstruction := (sourceDivisionResult_certificate p initial oldR
    lead inverse law).1
  have coefficientMeaning :
      fromCoefficients (castCoefficients p nextCoefficient) =
        oldCoefficient - quotient * currentCoefficient := by
    simp [nextCoefficient, oldCoefficient, quotient, currentCoefficient,
      sourceIntegerDifference_correct, multiplyIntegerLoops_correct]
  have identity :
      remainder -
          fromCoefficients (castCoefficients p nextCoefficient) * value =
        (oldPolynomial - oldCoefficient * value) -
          quotient * (divisor - currentCoefficient * value) := by
    rw [coefficientMeaning]
    linear_combination reconstruction
  change modulus ∣ remainder -
    fromCoefficients (castCoefficients p nextCoefficient) * value
  rw [identity]
  obtain ⟨oldWitness, oldEquation⟩ := oldInvariant
  obtain ⟨currentWitness, currentEquation⟩ := currentInvariant
  refine ⟨oldWitness - quotient * currentWitness, ?_⟩
  rw [oldEquation, currentEquation]
  ring

/-- A finite source inverse trace records the exact quotient and coefficient
    updates of Python `_polynomial_inverse_mod` and C# `InverseMod`. -/
inductive SourceInverseTrace (p : Nat) [Fact (Nat.Prime p)] :
    List Int → List Int → List Int → List Int → List Int → List Int → Prop where
  | done (oldR oldC coefficient : List Int) :
      SourceInverseTrace p oldR [] oldC coefficient oldR oldC
  | step (oldR initial oldC coefficient : List Int)
      (lead inverse : Int)
      (law : (lead : ZMod p) * (inverse : ZMod p) = 1)
      (found : manualInverseInt p lead = some inverse)
      (finalR finalC : List Int)
      (next : SourceInverseTrace p (initial ++ [lead])
        (sourceDivisionResult p initial oldR lead inverse law).2
        coefficient
        (sourceIntegerDifference p oldC
          (multiplyIntegerLoops p
            (sourceDivisionResult p initial oldR lead inverse law).1 coefficient))
        finalR finalC) :
      SourceInverseTrace p oldR (initial ++ [lead]) oldC coefficient
        finalR finalC

/-- Every canonical input pair has a terminating trace of the source loop. -/
theorem sourceInverseTrace_exists (p : Nat) [Fact (Nat.Prime p)]
    (oldR right oldC coefficient : List Int)
    (rightCanonical : normalizeFieldArray p right = right) :
    ∃ finalR finalC,
      SourceInverseTrace p oldR right oldC coefficient finalR finalC := by
  induction right using (measure List.length).wf.induction generalizing oldR oldC coefficient with
  | h right ih =>
      by_cases empty : right = []
      · subst right
        exact ⟨oldR, oldC, SourceInverseTrace.done oldR oldC coefficient⟩
      · let initial := right.dropLast
        let lead := right.getLast empty
        have decomposition : initial ++ [lead] = right :=
          List.dropLast_append_getLast empty
        have nonzero : (lead : ZMod p) ≠ 0 := by
          have h := normalizeFieldArray_lead_nonzero p right
            (by rw [rightCanonical]; exact empty)
          simpa only [rightCanonical] using h
        obtain ⟨inverse, found, law⟩ := manualInverseInt_correct p lead nonzero
        let division := sourceDivisionResult p initial oldR lead inverse law
        let nextCoefficient := sourceIntegerDifference p oldC
          (multiplyIntegerLoops p division.1 coefficient)
        have shorter : division.2.length < right.length := by
          have h := (sourceDivisionResult_certificate p initial oldR lead inverse law).2
          rw [decomposition] at h
          exact h
        have nextCanonical : normalizeFieldArray p division.2 = division.2 :=
          sourceDivisionResult_remainder_canonical p initial oldR lead inverse law
        obtain ⟨finalR, finalC, next⟩ :=
          ih division.2 shorter right coefficient nextCoefficient nextCanonical
        have next' : SourceInverseTrace p (initial ++ [lead])
            (sourceDivisionResult p initial oldR lead inverse law).2
            coefficient
            (sourceIntegerDifference p oldC
              (multiplyIntegerLoops p
                (sourceDivisionResult p initial oldR lead inverse law).1 coefficient))
            finalR finalC := by
          simpa only [decomposition, division, nextCoefficient] using next
        refine ⟨finalR, finalC, ?_⟩
        rw [← decomposition]
        exact SourceInverseTrace.step oldR initial oldC coefficient lead inverse
          law found finalR finalC next'

/-- Every completed source inverse trace has the exact polynomial gcd of its
    initial remainder pair, before the final leading-cell scaling. -/
theorem SourceInverseTrace.gcd_correct (p : Nat) [Fact (Nat.Prime p)]
    {oldR right oldC coefficient finalR finalC : List Int}
    (trace : SourceInverseTrace p oldR right oldC coefficient finalR finalC) :
    EuclideanDomain.gcd
      (fromCoefficients (castCoefficients p right))
      (fromCoefficients (castCoefficients p oldR)) =
        fromCoefficients (castCoefficients p finalR) := by
  induction trace with
  | done oldR oldC coefficient =>
      simp [castCoefficients, fromCoefficients_empty,
        EuclideanDomain.gcd_zero_left]
  | step oldR initial oldC coefficient lead inverse law found finalR finalC
      next ih =>
      rw [sourceDivisionResult_gcd_step p oldR initial lead inverse law]
      exact ih

/-- The coefficient returned by every finite source trace represents its
    final gcd as a multiple of the original value modulo the modulus. -/
theorem SourceInverseTrace.coefficient_invariant (p : Nat)
    [Fact (Nat.Prime p)]
    {oldR right oldC coefficient finalR finalC : List Int}
    (trace : SourceInverseTrace p oldR right oldC coefficient finalR finalC)
    (modulus value : Polynomial (ZMod p))
    (oldInvariant : modulus ∣
      fromCoefficients (castCoefficients p oldR) -
        fromCoefficients (castCoefficients p oldC) * value)
    (currentInvariant : modulus ∣
      fromCoefficients (castCoefficients p right) -
        fromCoefficients (castCoefficients p coefficient) * value) :
    modulus ∣ fromCoefficients (castCoefficients p finalR) -
      fromCoefficients (castCoefficients p finalC) * value := by
  induction trace with
  | done oldR oldC coefficient =>
      exact oldInvariant
  | step oldR initial oldC coefficient lead inverse law found finalR finalC
      next ih =>
      apply ih currentInvariant
      exact coefficient_step p oldR initial oldC coefficient lead inverse law
        modulus value oldInvariant currentInvariant

/-- Canonical source inputs keep the old remainder canonical all the way to
    the terminal singleton/zero test. -/
theorem SourceInverseTrace.final_canonical (p : Nat)
    [Fact (Nat.Prime p)]
    {oldR right oldC coefficient finalR finalC : List Int}
    (trace : SourceInverseTrace p oldR right oldC coefficient finalR finalC)
    (oldCanonical : normalizeFieldArray p oldR = oldR)
    (rightCanonical : normalizeFieldArray p right = right) :
    normalizeFieldArray p finalR = finalR := by
  induction trace with
  | done oldR oldC coefficient => exact oldCanonical
  | step oldR initial oldC coefficient lead inverse law found finalR finalC
      next ih =>
      apply ih rightCanonical
      exact sourceDivisionResult_remainder_canonical p initial oldR lead inverse law

/-- A canonical source array denoting a polynomial unit is exactly one
    nonzero leading cell, matching both hosts' `Length == 1` test. -/
theorem canonical_unit_array_singleton (p : Nat) [Fact (Nat.Prime p)]
    (values : List Int)
    (canonical : normalizeFieldArray p values = values)
    (unit : IsUnit (fromCoefficients (castCoefficients p values))) :
    ∃ lead : Int, values = [lead] ∧ (lead : ZMod p) ≠ 0 := by
  have polynomialNonzero : fromCoefficients (castCoefficients p values) ≠ 0 := by
    intro zero
    rw [zero] at unit
    exact not_isUnit_zero unit
  have nonempty : values ≠ [] := by
    intro empty
    apply polynomialNonzero
    rw [empty]
    rfl
  have degree := normalizeFieldArray_natDegree p values
    (by rw [canonical]; exact nonempty)
  rw [canonical] at degree
  have degreeZero := Polynomial.isUnit_iff_degree_eq_zero.mp unit
  rw [Polynomial.degree_eq_natDegree polynomialNonzero] at degreeZero
  have degreeZeroNat :
      (fromCoefficients (castCoefficients p values)).natDegree = 0 := by
    exact_mod_cast degreeZero
  change (fromCoefficients (castCoefficients p values)).natDegree =
    values.length - 1 at degree
  have lengthOne : values.length = 1 := by
    have positive := List.length_pos_of_ne_nil nonempty
    omega
  cases values with
  | nil => contradiction
  | cons lead rest =>
      cases rest with
      | nil =>
          refine ⟨lead, rfl, ?_⟩
          have h := normalizeFieldArray_lead_nonzero p [lead]
            (by simpa only [canonical] using nonempty)
          simpa [canonical] using h
      | cons next tail => simp at lengthOne

/-- A unit gcd makes the complete source extended-Euclid trace terminate
    with a nonzero singleton and a coefficient congruent to that singleton
    times the inverse of the original input. -/
theorem source_inverse_unit_trace (p : Nat) [Fact (Nat.Prime p)]
    (modulus value : List Int)
    (modulusCanonical : normalizeFieldArray p modulus = modulus)
    (valueCanonical : normalizeFieldArray p value = value)
    (unit : sourceMonicGcd p value modulus = [1]) :
    ∃ finalR finalC lead,
      SourceInverseTrace p modulus value [] [1] finalR finalC ∧
      finalR = [lead] ∧ (lead : ZMod p) ≠ 0 ∧
      fromCoefficients (castCoefficients p modulus) ∣
        fromCoefficients (castCoefficients p finalR) -
          fromCoefficients (castCoefficients p finalC) *
            fromCoefficients (castCoefficients p value) := by
  obtain ⟨finalR, finalC, trace⟩ :=
    sourceInverseTrace_exists p modulus value [] [1] valueCanonical
  let m := fromCoefficients (castCoefficients p modulus)
  let v := fromCoefficients (castCoefficients p value)
  have gcdUnit := (sourceMonicGcd_eq_one_iff_gcd_isUnit p value modulus).mp unit
  have finalUnit : IsUnit (fromCoefficients (castCoefficients p finalR)) := by
    rw [← trace.gcd_correct]
    have coprime : IsCoprime m v :=
      EuclideanDomain.gcd_isUnit_iff.mp gcdUnit
    change IsUnit (EuclideanDomain.gcd v m)
    exact EuclideanDomain.gcd_isUnit_iff.mpr coprime.symm
  have finalCanonical := trace.final_canonical p modulusCanonical valueCanonical
  obtain ⟨lead, singleton, leadNonzero⟩ :=
    canonical_unit_array_singleton p finalR finalCanonical finalUnit
  have oldInvariant : m ∣
      fromCoefficients (castCoefficients p modulus) -
        fromCoefficients (castCoefficients p ([] : List Int)) * v := by
    simp [m, castCoefficients, fromCoefficients_empty]
  have currentInvariant : m ∣
      fromCoefficients (castCoefficients p value) -
        fromCoefficients (castCoefficients p ([1] : List Int)) * v := by
    simp [v, castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  have coefficient := trace.coefficient_invariant p m v
    oldInvariant currentInvariant
  exact ⟨finalR, finalC, lead, trace, singleton, leadNonzero, coefficient⟩

/-- Scale the terminal coefficient by the manual inverse of its singleton
    gcd cell, then run the exact host source division by the monic modulus.
    The returned remainder is a genuine modular inverse. -/
theorem source_scaled_inverse_certificate (p : Nat) [Fact (Nat.Prime p)]
    (initial value finalC : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (coefficientDivides :
      fromCoefficients (castCoefficients p (initial ++ [1])) ∣
        fromCoefficients (castCoefficients p ([lead] : List Int)) -
          fromCoefficients (castCoefficients p finalC) *
            fromCoefficients (castCoefficients p value)) :
    let scaled := multiplyIntegerLoops p finalC [inverseLead]
    let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
    ∃ quotient : Polynomial (ZMod p),
      fromCoefficients (castCoefficients p value) *
        fromCoefficients (castCoefficients p result) =
      fromCoefficients (castCoefficients p (initial ++ [1])) * quotient + 1 := by
  let modulus := fromCoefficients (castCoefficients p (initial ++ [1]))
  let v := fromCoefficients (castCoefficients p value)
  let c := fromCoefficients (castCoefficients p finalC)
  let scaled := multiplyIntegerLoops p finalC [inverseLead]
  let scaledPolynomial := fromCoefficients (castCoefficients p scaled)
  let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
  let inverse := fromCoefficients (castCoefficients p result)
  have scaleMeaning : scaledPolynomial = c * Polynomial.C (inverseLead : ZMod p) := by
    simp [scaledPolynomial, scaled, c, multiplyIntegerLoops_correct,
      castCoefficients, fromCoefficients_cons, fromCoefficients_empty]
  have resultMeaning : inverse = scaledPolynomial %ₘ modulus := by
    have exact := (sourceDivisionResult_exact p initial scaled 1 1 (by simp)).1
    simpa [inverse, scaledPolynomial, modulus,
      normalized_polynomial_is_scaled] using exact
  have scalarInverse : Polynomial.C (lead : ZMod p) *
      Polynomial.C (inverseLead : ZMod p) = 1 := by
    rw [← map_mul, inverseLaw, map_one]
  have scaledDivides : modulus ∣ 1 - v * scaledPolynomial := by
    have scaledIdentity : 1 - v * scaledPolynomial =
        (fromCoefficients (castCoefficients p ([lead] : List Int)) - c * v) *
          Polynomial.C (inverseLead : ZMod p) := by
      rw [scaleMeaning]
      simp only [castCoefficients, fromCoefficients_cons,
        fromCoefficients_empty, mul_zero, add_zero]
      calc
        1 - v * (c * Polynomial.C (inverseLead : ZMod p)) =
            (Polynomial.C (lead : ZMod p) *
              Polynomial.C (inverseLead : ZMod p)) -
              (c * v) * Polynomial.C (inverseLead : ZMod p) := by
                rw [scalarInverse]
                ring
        _ = (Polynomial.C (lead : ZMod p) - c * v) *
              Polynomial.C (inverseLead : ZMod p) := by ring
    rw [scaledIdentity]
    obtain ⟨witness, equation⟩ := coefficientDivides
    refine ⟨witness * Polynomial.C (inverseLead : ZMod p), ?_⟩
    rw [equation]
    ring
  have remainderDifference : modulus ∣ scaledPolynomial - inverse := by
    have h := Polynomial.dvd_modByMonic_sub scaledPolynomial modulus
    rw [← resultMeaning] at h
    simpa only [neg_sub] using (dvd_neg.mpr h)
  have inverseDivides : modulus ∣ 1 - v * inverse := by
    obtain ⟨scaledWitness, scaledEquation⟩ := scaledDivides
    obtain ⟨differenceWitness, differenceEquation⟩ := remainderDifference
    refine ⟨scaledWitness + v * differenceWitness, ?_⟩
    linear_combination scaledEquation + v * differenceEquation
  obtain ⟨quotient, identity⟩ := inverseDivides
  refine ⟨-quotient, ?_⟩
  change v * inverse = modulus * -quotient + 1
  linear_combination -identity

/-- A unit gcd makes the complete source-shaped inverse route succeed:
    extended Euclid terminates with a singleton, its manual scalar inverse
    exists, and reducing the scaled coefficient returns an actual inverse
    modulo the host's monic torsion modulus. -/
theorem source_inverse_mod_exists (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int)
    (modulusCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value)
    (unit : sourceMonicGcd p value (initial ++ [1]) = [1]) :
    ∃ finalC lead inverseLead,
      manualInverseInt p lead = some inverseLead ∧
      ∃ inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1,
        let result := (sourceDivisionResult p initial
          (multiplyIntegerLoops p finalC [inverseLead]) 1 1 (by simp)).2
        ∃ quotient : Polynomial (ZMod p),
          fromCoefficients (castCoefficients p value) *
            fromCoefficients (castCoefficients p result) =
          fromCoefficients (castCoefficients p (initial ++ [1])) * quotient + 1 := by
  obtain ⟨finalR, finalC, lead, trace, singleton, leadNonzero,
      coefficient⟩ := source_inverse_unit_trace p (initial ++ [1]) value
      modulusCanonical valueCanonical unit
  obtain ⟨inverseLead, found, inverseLaw⟩ :=
    manualInverseInt_correct p lead leadNonzero
  rw [singleton] at coefficient
  obtain ⟨quotient, certificate⟩ :=
    source_scaled_inverse_certificate p initial value finalC lead inverseLead
      inverseLaw coefficient
  exact ⟨finalC, lead, inverseLead, found, inverseLaw, quotient, certificate⟩

theorem one_mod_monic_parent (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (positive : 0 < initial.length) :
    (1 : Polynomial (ZMod p)) %ₘ
      fromCoefficients (castCoefficients p (initial ++ [1])) = 1 := by
  let modulus := fromCoefficients (castCoefficients p (initial ++ [1]))
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have normalized : fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p (initial ++ [1]) 1)) = modulus := by
    rw [normalized_polynomial_is_scaled]
    simp [modulus]
  rw [normalized] at certified
  have degreePositive : (0 : WithBot Nat) < modulus.degree := by
    rw [Polynomial.degree_eq_natDegree certified.monic.ne_zero,
      certified.natDegree_eq]
    exact_mod_cast positive
  exact (Polynomial.modByMonic_eq_self_iff certified.monic).2
    (by rw [Polynomial.degree_one]; exact degreePositive)

/-- The final host check `Div(value * result, modulus).Remainder == [1]`
    follows from the source-loop coefficient invariant. -/
theorem source_inverse_remainder_one (p : Nat) [Fact (Nat.Prime p)]
    (initial value result : List Int)
    (positive : 0 < initial.length)
    (certificate :
      ∃ quotient : Polynomial (ZMod p),
        fromCoefficients (castCoefficients p value) *
          fromCoefficients (castCoefficients p result) =
        fromCoefficients (castCoefficients p (initial ++ [1])) * quotient + 1) :
    (sourceDivisionResult p initial
      (multiplyIntegerLoops p value result) 1 1 (by simp)).2 = [1] := by
  let modulus := fromCoefficients (castCoefficients p (initial ++ [1]))
  let product := multiplyIntegerLoops p value result
  let remainder := (sourceDivisionResult p initial product 1 1 (by simp)).2
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
  have normalized : fromCoefficients (castCoefficients p
      (normalizeIntegerCoefficients p (initial ++ [1]) 1)) = modulus := by
    rw [normalized_polynomial_is_scaled]
    simp [modulus]
  rw [normalized] at certified
  obtain ⟨quotient, equation⟩ := certificate
  have productDifference : modulus ∣
      fromCoefficients (castCoefficients p product) - 1 := by
    refine ⟨quotient, ?_⟩
    rw [multiplyIntegerLoops_correct, equation]
    ring
  have remainderOne : fromCoefficients (castCoefficients p remainder) = 1 := by
    rw [(sourceDivisionResult_exact p initial product 1 1 (by simp)).1]
    simp only [normalized_polynomial_is_scaled, Int.cast_one,
      map_one, _root_.mul_one]
    rw [Polynomial.modByMonic_eq_of_dvd_sub certified.monic productDifference]
    exact one_mod_monic_parent p initial positive
  have canonical := sourceDivisionResult_remainder_canonical p initial product
    1 1 (by simp)
  have normalizedOne :=
    (normalizeFieldArray_eq_one_iff_polynomial_one p remainder).2 remainderOne
  exact canonical.symm.trans normalizedOne

/-- The host's second inverse check reconstructs the exact canonical
    integer array, not just an equal polynomial. -/
theorem source_inverse_reconstruction_literal (p : Nat)
    [Fact (Nat.Prime p)] (initial product : List Int)
    (productCanonical : normalizeFieldArray p product = product) :
    let division := sourceDivisionResult p initial product 1 1 (by simp)
    sourceIntegerAdd p
      (multiplyIntegerLoops p division.1 (initial ++ [1])) division.2 =
        product := by
  let division := sourceDivisionResult p initial product 1 1 (by simp)
  let reconstructed := sourceIntegerAdd p
    (multiplyIntegerLoops p division.1 (initial ++ [1])) division.2
  have sourceIdentity := (sourceDivisionResult_certificate p initial product
    1 1 (by simp)).1
  have polynomialIdentity :
      fromCoefficients (castCoefficients p reconstructed) =
        fromCoefficients (castCoefficients p product) := by
    rw [sourceIntegerAdd_correct, multiplyIntegerLoops_correct]
    linear_combination sourceIdentity
  have reconstructedCanonical :
      normalizeFieldArray p reconstructed = reconstructed := by
    change normalizeFieldArray p
      (normalizeFieldArray p
        (addIntegerLists p
          (multiplyIntegerLoops p division.1 (initial ++ [1])) division.2)) =
      normalizeFieldArray p
        (addIntegerLists p
          (multiplyIntegerLoops p division.1 (initial ++ [1])) division.2)
    exact normalizeFieldArray_idempotent p _
  have arrays := normalizeFieldArray_eq_of_polynomial_eq p reconstructed
    product polynomialIdentity
  rw [reconstructedCanonical, productCanonical] at arrays
  exact arrays

/-- The complete source-shaped inverse path passes both literal guards in
    Python and C# whenever the input gcd is a unit and the torsion modulus
    has positive degree. -/
theorem source_inverse_mod_checked (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int)
    (positive : 0 < initial.length)
    (modulusCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value)
    (unit : sourceMonicGcd p value (initial ++ [1]) = [1]) :
    ∃ finalC lead inverseLead,
      manualInverseInt p lead = some inverseLead ∧
      let scaled := multiplyIntegerLoops p finalC [inverseLead]
      let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
      let product := multiplyIntegerLoops p value result
      let check := sourceDivisionResult p initial product 1 1 (by simp)
      check.2 = [1] ∧
        sourceIntegerAdd p
          (multiplyIntegerLoops p check.1 (initial ++ [1])) check.2 = product := by
  obtain ⟨finalC, lead, inverseLead, found, inverseLaw,
      quotient, certificate⟩ :=
    source_inverse_mod_exists p initial value modulusCanonical valueCanonical unit
  let scaled := multiplyIntegerLoops p finalC [inverseLead]
  let result := (sourceDivisionResult p initial scaled 1 1 (by simp)).2
  let product := multiplyIntegerLoops p value result
  have remainderOne := source_inverse_remainder_one p initial value result
    positive ⟨quotient, certificate⟩
  have productCanonical : normalizeFieldArray p product = product :=
    normalizeFieldArray_multiplyIntegerLoops p value result
  have reconstruction := source_inverse_reconstruction_literal p initial product
    productCanonical
  exact ⟨finalC, lead, inverseLead, found, remainderOne, reconstruction⟩

end Cryptopals.SchoofInverseBridge
