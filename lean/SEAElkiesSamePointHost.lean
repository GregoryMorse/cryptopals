import SEAElkiesSourceSamePointTrace

set_option autoImplicit false

/-! The two hosts' same-point routine tests both infinity coordinates,
then reversed projective x, then reversed projective y. Each reached
successful zero test yields exactly one of the six comparison branches. -/
namespace Cryptopals.SEAElkiesSamePointHost

open Polynomial SchoofPairProjective
open SchoofTorsionRing (Pair)
open SEAElkiesSourceBranchTrace SEAElkiesSourceSamePointTrace

/-- Mathematical decision implemented by the host's exact-zero check,
inverse-success branch, and split request. This is a specification;
the literal inverse and array routines still need refinement receipts. -/
noncomputable def mathematicalZero
    {F : Type*} [Field F]
    (psi f : F[X]) (value : Pair F[X]) : Option Bool := by
  classical
  exact if value = SchoofTorsionRing.zero then some true
    else if ∃ inverse quotient : F[X],
      (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
        psi * quotient + 1
    then some false else none

theorem mathematical_zero_of_exact
    {F : Type*} [Field F]
    (psi f : F[X]) (value : Pair F[X])
    (exactZero : value = SchoofTorsionRing.zero) :
    mathematicalZero psi f value = some true := by
  simp [mathematicalZero, exactZero]

theorem mathematical_zero_of_inverse
    {F : Type*} [Field F]
    (psi f : F[X]) (value : Pair F[X])
    (nonzero : value ≠ SchoofTorsionRing.zero)
    (inverse quotient : F[X])
    (certificate :
      (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
        psi * quotient + 1) :
    mathematicalZero psi f value = some false := by
  classical
  have unit : ∃ inverse quotient : F[X],
      (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
        psi * quotient + 1 := ⟨inverse, quotient, certificate⟩
  simp [mathematicalZero, nonzero, unit]

theorem mathematical_zero_certified
    {F : Type*} [Field F]
    (psi f : F[X]) (value : Pair F[X]) (result : Bool)
    (returned : mathematicalZero psi f value = some result) :
    ValueDecision psi f value result := by
  classical
  by_cases exactZero : value = SchoofTorsionRing.zero
  · have equal : result = true := by
      simpa [mathematicalZero, exactZero] using returned.symm
    subst result
    exact ValueDecision.isZero exactZero
  · by_cases unit : ∃ inverse quotient : F[X],
        (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
          psi * quotient + 1
    · have equal : result = false := by
        simpa [mathematicalZero, exactZero, unit] using returned.symm
      subst result
      obtain ⟨inverse, quotient, certificate⟩ := unit
      exact ValueDecision.isUnit exactZero inverse quotient certificate
    · simp [mathematicalZero, exactZero, unit] at returned

/-- A successful low-first array inverse receipt supplies the `false`
branch of the mathematical zero test. Both host languages can emit this
finite certificate after their manual inverse routine returns. -/
theorem mathematical_zero_of_array_inverse
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (value : Pair F[X])
    (nonzero : value ≠ SchoofTorsionRing.zero)
    (modulusLow reducedNorm inverse quotient : List F)
    (modulusMeaning :
      SchoofTorsionRing.fromCoefficients modulusLow = psi)
    (normMeaning : SchoofTorsionRing.fromCoefficients reducedNorm =
      (value.constant ^ 2 - value.timesY ^ 2 * f) %ₘ psi)
    (certificate :
      SchoofTorsionRing.multiplyCoefficientLists reducedNorm inverse =
        SchoofTorsionRing.addCoefficientLists
          (SchoofTorsionRing.multiplyCoefficientLists
            modulusLow quotient) [1]) :
    mathematicalZero psi f value = some false := by
  have decision := ValueDecision.unit_of_array_inverse psi f value
    nonzero modulusLow reducedNorm inverse quotient modulusMeaning
    normMeaning certificate
  cases decision with
  | isUnit nonzero witness other identity =>
      exact mathematical_zero_of_inverse psi f value nonzero
        witness other identity

noncomputable def sourceSameReturn
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Option Bool)
    (left right : RawPoint (K := F)) : Option Bool := do
  let leftZero ← zero left.z
  let rightZero ← zero right.z
  if leftZero || rightZero then
    return leftZero && rightZero
  let sameX ← zero (qsameCrossX psi f left right)
  if !sameX then
    return false
  zero (qsameCrossY psi f left right)

/-- The branch result when every visited zero test returns a Boolean. -/
noncomputable def sourceSameBool
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Bool)
    (left right : RawPoint (K := F)) : Bool :=
  let leftZero := zero left.z
  let rightZero := zero right.z
  if leftZero || rightZero then leftZero && rightZero
  else if !(zero (qsameCrossX psi f left right)) then false
  else zero (qsameCrossY psi f left right)

theorem source_same_total
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Bool)
    (left right : RawPoint (K := F)) :
    sourceSameReturn psi f (fun value => some (zero value)) left right =
      some (sourceSameBool psi f zero left right) := by
  cases leftResult : zero left.z <;>
    cases rightResult : zero right.z <;>
    cases xResult : zero (qsameCrossX psi f left right) <;>
    simp [sourceSameReturn, sourceSameBool, leftResult, rightResult,
      xResult]

theorem same_trace_of_return
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Option Bool)
    (certified : ∀ value result,
      zero value = some result → ValueDecision psi f value result)
    (left right : RawPoint (K := F)) (result : Bool)
    (returned : sourceSameReturn psi f zero left right = some result) :
    SameTrace psi f left right result := by
  cases leftResult : zero left.z with
  | none => simp [sourceSameReturn, leftResult] at returned
  | some leftZero =>
      cases rightResult : zero right.z with
      | none => simp [sourceSameReturn, leftResult, rightResult] at returned
      | some rightZero =>
          have leftCert := certified left.z leftZero leftResult
          have rightCert := certified right.z rightZero rightResult
          cases leftZero with
          | true =>
              cases rightZero with
              | true =>
                  have equal : result = true := by
                    simpa [sourceSameReturn, leftResult, rightResult]
                      using returned.symm
                  subst result
                  exact SameTrace.bothInfinity leftCert rightCert
              | false =>
                  have equal : result = false := by
                    simpa [sourceSameReturn, leftResult, rightResult]
                      using returned.symm
                  subst result
                  exact SameTrace.leftInfinity leftCert rightCert
          | false =>
              cases rightZero with
              | true =>
                  have equal : result = false := by
                    simpa [sourceSameReturn, leftResult, rightResult]
                      using returned.symm
                  subst result
                  exact SameTrace.rightInfinity leftCert rightCert
              | false =>
                  cases xResult : zero (qsameCrossX psi f left right) with
                  | none =>
                      simp [sourceSameReturn, leftResult, rightResult,
                        xResult] at returned
                  | some sameX =>
                      have xCert := certified _ sameX xResult
                      cases sameX with
                      | false =>
                          have equal : result = false := by
                            simpa [sourceSameReturn, leftResult, rightResult,
                              xResult] using returned.symm
                          subst result
                          exact SameTrace.differentX leftCert rightCert xCert
                      | true =>
                          cases yResult : zero (qsameCrossY psi f left right) with
                          | none =>
                              simp [sourceSameReturn, leftResult, rightResult,
                                xResult, yResult] at returned
                          | some sameY =>
                              have yCert := certified _ sameY yResult
                              cases sameY with
                              | false =>
                                  have equal : result = false := by
                                    simpa [sourceSameReturn, leftResult,
                                      rightResult, xResult, yResult]
                                      using returned.symm
                                  subst result
                                  exact SameTrace.differentY leftCert rightCert
                                    xCert yCert
                              | true =>
                                  have equal : result = true := by
                                    simpa [sourceSameReturn, leftResult,
                                      rightResult, xResult, yResult]
                                      using returned.symm
                                  subst result
                                  exact SameTrace.equal leftCert rightCert
                                    xCert yCert

theorem same_trace_of_total_certified
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Bool)
    (certified : ∀ value, ValueDecision psi f value (zero value))
    (left right : RawPoint (K := F)) :
    SameTrace psi f left right (sourceSameBool psi f zero left right) := by
  apply same_trace_of_return psi f (fun value => some (zero value))
  · intro value result returned
    have equal : result = zero value := Option.some.inj returned.symm
    subst result
    exact certified value
  · exact source_same_total psi f zero left right

theorem same_return_decides_equality
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Option Bool)
    (certified : ∀ value result,
      zero value = some result → ValueDecision psi f value result)
    (left right : RawPoint (K := F)) (result : Bool)
    (returned : sourceSameReturn psi f zero left right = some result) :
    qsamePointSource psi f left right ↔ result = true :=
  (same_trace_of_return psi f zero certified left right result returned).result_iff

/-- A successful host comparison decides equality of the two certified
elliptic-curve points, including the sign of the candidate. -/
theorem same_return_decoded_iff
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X])
    (zero : Pair F[X] → Option Bool)
    (certified : ∀ value result,
      zero value = some result → ValueDecision psi f value result)
    (a b x y : F)
    (root : psi.eval x = 0) (curveEquation : y * y = f.eval x)
    (left right : RawPoint (K := F))
    (certifiedLeft certifiedRight :
      Cryptopals.SchoofProjectiveScale.Certified a b)
    (leftMeaning : fieldSpecialize x y left = certifiedLeft.raw)
    (rightMeaning : fieldSpecialize x y right = certifiedRight.raw)
    (result : Bool)
    (returned : sourceSameReturn psi f zero left right = some result) :
    result = true ↔
      Cryptopals.SchoofProjectiveScale.decoded certifiedLeft =
        Cryptopals.SchoofProjectiveScale.decoded certifiedRight :=
  (same_trace_of_return psi f zero certified left right result returned).decoded_iff
    psi f a b x y root curveEquation left right certifiedLeft certifiedRight
    leftMeaning rightMeaning result

theorem same_trace_of_mathematical_return
    {F : Type*} [Field F]
    (psi f : F[X])
    (left right : RawPoint (K := F)) (result : Bool)
    (returned : sourceSameReturn psi f (mathematicalZero psi f)
      left right = some result) :
    SameTrace psi f left right result :=
  same_trace_of_return psi f (mathematicalZero psi f)
    (mathematical_zero_certified psi f) left right result returned

end Cryptopals.SEAElkiesSamePointHost
