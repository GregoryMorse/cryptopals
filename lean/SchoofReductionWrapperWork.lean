import SchoofDivisionWrapperWork

set_option autoImplicit false

/-! Both native preparation policies of schoolbook quotient reduction.
`trimFirst=false` is Python and `true` is C#. The constructor's one-time
monic-modulus preparation belongs to the quotient lifecycle cost, not to
each call of this already prepared reduction core. -/
namespace Cryptopals.SchoofReductionWrapperWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofTorsionRing

def prepare (p : Nat) (trimFirst : Bool) (input : List Int) : List Int :=
  if trimFirst then normalizeFieldArray p input else reduceIntegerCoefficients p input

def finish (p : Nat) (trimFirst : Bool) (values : List Int) : List Int :=
  if trimFirst then normalizeFieldArray p values else trimIntegerHighZeros values

def execute (p : Nat) (trimFirst : Bool) (low input : List Int) : SchoofReductionSweepWork.Report :=
  let values := prepare p trimFirst input
  SchoofReductionSweepWork.run p low low.length values.length values (le_refl _) rfl

def rawResult (p : Nat) (trimFirst : Bool) (low input : List Int) : List Int :=
  (execute p trimFirst low input).values.take low.length

def result (p : Nat) (trimFirst : Bool) (low input : List Int) : List Int :=
  finish p trimFirst (rawResult p trimFirst low input)

def cost (p : Nat) (trimFirst : Bool) (low input : List Int) : Nat :=
  let final := rawResult p trimFirst low input
  SchoofSchoolbookWork.normalizationCost p input +
    (if trimFirst then (SchoofTrimWork.run (reduceIntegerCoefficients p input)).checks else 0) +
    (execute p trimFirst low input).cost +
    (if trimFirst then SchoofSchoolbookWork.normalizationCost p final else 0) +
    (SchoofTrimWork.run (if trimFirst then reduceIntegerCoefficients p final else final)).checks

def budget (bits inputBits count degree : Nat) : Nat :=
  count*((inputBits+bits+1)^2+2)+(count-degree)*(degree*SchoofSubtractionRowWork.updateBudget bits+4)+
    count+degree*((2*bits+1)^2+3)+5

theorem prepare_length (p : Nat) (trimFirst : Bool) (input : List Int) :
    (prepare p trimFirst input).length ≤ input.length := by
  cases trimFirst
  · simp [prepare,reduceIntegerCoefficients]
  · exact normalizeFieldArray_length_le p input

theorem prepare_canonical (p : Nat) (positive : 0<p) (trimFirst : Bool) (input : List Int) :
    Canonical p (prepare p trimFirst input) := by
  cases trimFirst
  · exact mapped_canonical p positive input
  · exact normalized_canonical p positive input

theorem prepare_polynomial (p : Nat) (trimFirst : Bool) (input : List Int) :
    fromCoefficients (castCoefficients p (prepare p trimFirst input)) = fromCoefficients (castCoefficients p input) := by
  cases trimFirst
  · exact congrArg fromCoefficients (cast_reduceIntegerCoefficients p input)
  · exact normalizeFieldArray_polynomial p input

theorem raw_result_exact (p : Nat) (trimFirst : Bool) (low input : List Int) :
    rawResult p trimFirst low input = integerArrayResultSkip p low (prepare p trimFirst input) := by
  unfold rawResult execute integerArrayResultSkip
  rw [SchoofReductionSweepWork.result_exact]

theorem raw_result_length (p : Nat) (trimFirst : Bool) (low input : List Int) :
    (rawResult p trimFirst low input).length ≤ low.length := List.length_take_le ..

theorem raw_result_canonical (p : Nat) (positive : 0<p) (trimFirst : Bool) (low input : List Int) :
    Canonical p (rawResult p trimFirst low input) :=
  take_canonical p _ low.length (SchoofReductionSweepWork.result_canonical p positive low low.length
    (prepare p trimFirst input).length (prepare p trimFirst input) (le_refl _) rfl
      (prepare_canonical p positive trimFirst input))

theorem finish_exact (p : Nat) (trimFirst : Bool) (values : List Int) (valid : Canonical p values) :
    finish p trimFirst values = trimIntegerHighZeros values := by
  cases trimFirst
  · rfl
  · have mapped : reduceIntegerCoefficients p values = values := by
      unfold reduceIntegerCoefficients
      induction values with
      | nil => rfl
      | cons value rest ih =>
          simp only [List.map_cons,cell_reduced p value (valid value List.mem_cons_self),List.cons.injEq,true_and]
          exact ih (fun next member => valid next (List.mem_cons_of_mem value member))
    exact congrArg trimIntegerHighZeros mapped

theorem finish_polynomial (p : Nat) (trimFirst : Bool) (values : List Int) :
    fromCoefficients (castCoefficients p (finish p trimFirst values)) = fromCoefficients (castCoefficients p values) := by
  cases trimFirst
  · exact fromCoefficients_cast_trimIntegerHighZeros p values
  · exact normalizeFieldArray_polynomial p values

theorem result_canonical (p : Nat) (positive : 0<p) (trimFirst : Bool) (low input : List Int) :
    normalizeFieldArray p (result p trimFirst low input) = result p trimFirst low input := by
  unfold result
  rw [finish_exact p trimFirst _ (raw_result_canonical p positive trimFirst low input)]
  exact normalizeFieldArray_trim_of_reduced p _
    (fun value member => cell_reduced p value (raw_result_canonical p positive trimFirst low input value member))

theorem result_correct (p : Nat) [Fact (Nat.Prime p)] (trimFirst : Bool) (initial input : List Int)
    (lead inverseLead : Int) (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) :
    let modulus := normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead
    fromCoefficients (castCoefficients p (result p trimFirst (modulus.take initial.length) input)) =
      fromCoefficients (castCoefficients p input) %ₘ fromCoefficients (castCoefficients p modulus) := by
  dsimp only
  unfold result
  rw [finish_polynomial,raw_result_exact,cast_integerArrayResultSkip_eq,
    normalized_integerArrayResult_correct p initial (prepare p trimFirst input) lead inverseLead inverseLaw,
    prepare_polynomial]

theorem policies_agree (p : Nat) [Fact (Nat.Prime p)] (initial input : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1) :
    let low := (normalizeIntegerCoefficients p (initial ++ [lead]) inverseLead).take initial.length
    result p false low input = result p true low input := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  have equal := normalizeFieldArray_eq_of_polynomial_eq p _ _
    ((result_correct p false initial input lead inverseLead inverseLaw).trans
      (result_correct p true initial input lead inverseLead inverseLaw).symm)
  simpa only [result_canonical p positive] using equal

theorem cost_bound (p bits inputBits : Nat) (positive : 0<p) (within : p<2^bits)
    (trimFirst : Bool) (low input : List Int) (lowValid : Canonical p low)
    (bounded : ∀ value ∈ input, value.natAbs.size ≤ inputBits) :
    cost p trimFirst low input ≤ budget bits inputBits input.length low.length := by
  have initialCost := SchoofDivisionWrapperWork.normalization_pointwise p bits inputBits within input bounded
  have initialTrim : (if trimFirst then (SchoofTrimWork.run (reduceIntegerCoefficients p input)).checks else 0) ≤ input.length+1 := by
    cases trimFirst
    · exact Nat.zero_le _
    · have bound := SchoofTrimWork.checks_bound (reduceIntegerCoefficients p input)
      simpa only [Bool.true_eq,↓reduceIte,reduceIntegerCoefficients,List.length_map] using bound
  have preparedBound := prepare_length p trimFirst input
  have core := SchoofReductionSweepWork.cost_bound p bits positive within low low.length
    (prepare p trimFirst input).length (prepare p trimFirst input) (le_refl _) rfl
    (prepare_canonical p positive trimFirst input) lowValid
  change (execute p trimFirst low input).cost ≤ _ at core
  have rowCount := Nat.sub_le_sub_right preparedBound low.length
  have coreProduct := Nat.mul_le_mul_right (low.length*SchoofSubtractionRowWork.updateBudget bits+4) rowCount
  have finalBound := raw_result_length p trimFirst low input
  have finalValid := raw_result_canonical p positive trimFirst low input
  have finalCost : (if trimFirst then SchoofSchoolbookWork.normalizationCost p (rawResult p trimFirst low input) else 0) ≤
      (rawResult p trimFirst low input).length*((2*bits+1)^2+2)+1 := by
    cases trimFirst
    · exact Nat.zero_le _
    · exact SchoofDivisionWrapperWork.normalization_canonical p bits within _ finalValid
  have finalTrim := SchoofTrimWork.checks_bound
    (if trimFirst then reduceIntegerCoefficients p (rawResult p trimFirst low input) else rawResult p trimFirst low input)
  have finalLength : (if trimFirst then reduceIntegerCoefficients p (rawResult p trimFirst low input) else rawResult p trimFirst low input).length =
      (rawResult p trimFirst low input).length := by cases trimFirst <;> simp [reduceIntegerCoefficients]
  rw [finalLength] at finalTrim
  have finalProduct := Nat.mul_le_mul_right ((2*bits+1)^2+2) finalBound
  unfold cost budget
  dsimp only
  simp only [Nat.mul_add] at *
  omega

end Cryptopals.SchoofReductionWrapperWork
