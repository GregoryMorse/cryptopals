import RC4L2Concrete

/-! A high-confidence empirical test of the explicit RC4 output-law premise.
The statistical statement assumes IID samples from the true key law,
independent of the published table used to fix the score weights. That same
published table passes the arithmetic test but is not an independent sample. -/
namespace Cryptopals.RC4EmpiricalInterior

open RC4ScoreMoment RC4ScoreMomentTotal RC4ScoreMomentTotalTail
open RC4Affinity RC4AffinityJoint RC4ScoreMomentJoint Classical
open MeasureTheory ProbabilityTheory
open RC4L2Bridge RC4L2Core RC4ReferenceCounts RC4ReferenceCountCaps
open RC4ReferenceRobustMoment RC4ScoreMomentReference

noncomputable section

abbrev Byte := Fin 256

def firstLimit (position : Fin 2) : ℝ :=
  if position = 0 then 3*(1/2)^22 else (1/2)^21

def secondLimit (position : Fin 2) : ℝ :=
  if position = 0 then 7*(1/2)^21 else 7*(1/2)^22

def meanSlack (position : Fin 2) : ℝ :=
  if position = 0 then (1/2)^23 else 3*(1/2)^26
def secondSlack : ℝ := (1/2)^27
def minimumSamples : Nat := 2^39

def rowGuard (f : Byte → ℝ) (n : Nat) (position : Fin 2)
    (sample : Fin n → Byte) : Prop :=
  guardAccepted f n (firstLimit position) (meanSlack position)
    (secondLimit position) secondSlack sample

private theorem z16_strong_first (rival : Fin 255) :
    mean q16 (normalizedWeights 0 rival) ≤ -firstLimit 0-meanSlack 0 := by
  have h := reference_mean_le_l2 z16Count (Fin.succ rival)
    142334119071 sampleCount
    (fun value => lt_of_lt_of_le (by norm_num : 0 < 137266888856)
      (z16_min_count value))
    (fun value => by exact_mod_cast z16_max_count value)
    z16Count_total (by norm_num [sampleCount])
  have lower : (44990980378586695168 : ℝ) ≤ xorL2 z16Count (Fin.succ rival) := by
    exact_mod_cast (RC4L2Z16.bound (Fin.succ rival) (Fin.succ_ne_zero rival)).1
  have quotient :
      -(xorL2 z16Count (Fin.succ rival) : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) ≤
      -(44990980378586695168 : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) :=
    div_le_div_of_nonneg_right (neg_le_neg lower) (by norm_num [sampleCount])
  have numeric :
      -(44990980378586695168 : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 ≤
      -firstLimit 0-meanSlack 0 := by
    norm_num [sampleCount, firstLimit, meanSlack]
  have h' : mean q16 (normalizedWeights 0 rival) ≤
      -(xorL2 z16Count (Fin.succ rival) : ℝ)/
        (8*142334119071*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 := by
    simpa only [mean, q16, normalizedWeights, weights, counts, ite_true] using h
  exact h'.trans ((add_le_add_left quotient _).trans numeric)

private theorem z32_strong_first (rival : Fin 255) :
    mean q32 (normalizedWeights 1 rival) ≤ -firstLimit 1-meanSlack 1 := by
  have h := reference_mean_le_l2 z32Count (Fin.succ rival)
    140732139806 sampleCount
    (fun value => lt_of_lt_of_le (by norm_num : 0 < 137301272674)
      (z32_min_count value))
    (fun value => by exact_mod_cast z32_max_count value)
    z32Count_total (by norm_num [sampleCount])
  have lower : (20718643139874144592 : ℝ) ≤ xorL2 z32Count (Fin.succ rival) := by
    exact_mod_cast (RC4L2Z32.bound (Fin.succ rival) (Fin.succ_ne_zero rival)).1
  have quotient :
      -(xorL2 z32Count (Fin.succ rival) : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) ≤
      -(20718643139874144592 : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) :=
    div_le_div_of_nonneg_right (neg_le_neg lower) (by norm_num [sampleCount])
  have numeric :
      -(20718643139874144592 : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 ≤
      -firstLimit 1-meanSlack 1 := by
    norm_num [sampleCount, firstLimit, meanSlack]
  have h' : mean q32 (normalizedWeights 1 rival) ≤
      -(xorL2 z32Count (Fin.succ rival) : ℝ)/
        (8*140732139806*(sampleCount : ℝ)) + 1/(2 : ℝ)^64 := by
    simpa only [mean, q32, normalizedWeights, weights, counts,
      show (1 : Fin 2) ≠ 0 by decide, ite_false] using h
  exact h'.trans ((add_le_add_left quotient _).trans numeric)

theorem paper_table_has_margin (position : Fin 2) (rival : Fin 255) :
    mean (RC4ScoreMomentAttack.referenceLaw position)
      (RC4ScoreMomentReference.normalizedWeights position rival) ≤
        -firstLimit position-meanSlack position ∧
    mean (RC4ScoreMomentAttack.referenceLaw position)
      (fun value => (RC4ScoreMomentReference.normalizedWeights position rival value)^2) ≤
        secondLimit position-secondSlack := by
  fin_cases position
  · constructor
    · simpa [RC4ScoreMomentAttack.referenceLaw] using z16_strong_first rival
    · convert RC4L2Concrete.z16_reference_second_l2_transfer rival using 1 <;>
        norm_num [secondLimit, secondSlack, RC4ScoreMomentAttack.referenceLaw,
          RC4ScoreMomentTotalTail.radius, RC4ScoreMoment.varianceCap]
  · constructor
    · simpa [RC4ScoreMomentAttack.referenceLaw] using z32_strong_first rival
    · convert RC4L2Concrete.z32_reference_second_l2_transfer rival using 1 <;>
        norm_num [secondLimit, secondSlack, RC4ScoreMomentAttack.referenceLaw,
          RC4ScoreMomentTotalTail.radius, RC4ScoreMoment.varianceCap]

def allEvidence (f : Fin 2 → Fin 255 → Byte → ℝ) (n : Nat)
    (sample : Fin 2 → Fin n → Byte) : Prop :=
  ∀ position rival, rowGuard (f position rival) n position (sample position)

def integerGuard (weights : Byte → Int) (counts : Byte → Nat)
    (n : Nat) (position : Fin 2) : Prop :=
  (∑ value : Byte, (counts value : Int)*weights value) ≤
    (if position = 0 then -(3*(2 : Int)^42+(2 : Int)^41)*n
      else -((2 : Int)^43+3*(2 : Int)^38)*n) ∧
  (∑ value : Byte, (counts value : Int)*(weights value)^2) ≤
    (if position = 0 then (7*(2 : Int)^107-(2 : Int)^101)*n
      else (7*(2 : Int)^106-(2 : Int)^101)*n)

theorem integer_histogram_guard_iff (sample : Fin n → Byte)
    (weights : Byte → Int) (position : Fin 2) :
    integerGuard weights (RC4SampleHist.histogram sample) n position ↔
      rowGuard (fun value => (weights value : ℝ)/(2 : ℝ)^64) n position sample := by
  rw [rowGuard, guardAccepted,
    RC4ScoreMomentJoint.histogram_integer_linear_sum,
    RC4ScoreMomentJoint.histogram_integer_square_sum]
  simp only [integerGuard]
  have positive64 : (0 : ℝ) < (2 : ℝ)^64 := by positivity
  have positive128 : (0 : ℝ) < (2 : ℝ)^128 := by positivity
  rw [div_le_iff₀ positive64, div_le_iff₀ positive128]
  fin_cases position <;>
    norm_num [firstLimit, secondLimit, meanSlack, secondSlack] <;>
    ring_nf <;> norm_cast

def allIntegerEvidence (n : Nat) (sample : Fin 2 → Fin n → Byte) : Prop :=
  ∀ position rival, integerGuard (RC4ScoreMomentReference.weights position rival)
    (RC4SampleHist.histogram (sample position)) n position

theorem all_integer_evidence_iff (sample : Fin 2 → Fin n → Byte) :
    allIntegerEvidence n sample ↔
      allEvidence RC4ScoreMomentReference.normalizedWeights n sample := by
  simp only [allIntegerEvidence, allEvidence, integer_histogram_guard_iff]
  rfl

theorem row_false_interior_100 (p f : Byte → ℝ) (n : Nat) (position : Fin 2)
    (budget : minimumSamples ≤ n)
    (nonnegative : ∀ value, 0 ≤ p value)
    (normalized : (∑ value : Byte, p value) = 1)
    (bounded : ∀ value, |f value| ≤ 1/16)
    (bad : -firstLimit position < mean p f ∨
      secondLimit position < mean p (fun value => (f value)^2)) :
    acceptedMass p f n (firstLimit position) (meanSlack position)
      (secondLimit position) secondSlack ≤ 2*Real.exp (-100) := by
  have nBound : (2^39 : ℝ) ≤ n := by exact_mod_cast budget
  have firstExponent :
      -(1/64 : ℝ)*(n*meanSlack position) + n*(secondLimit position*(1/64)^2) ≤ -100 := by
    fin_cases position <;> norm_num [meanSlack, secondLimit] at ⊢ <;> nlinarith [nBound]
  have secondExponent :
      (n : ℝ)*(-(1/2 : ℝ)*secondSlack + (1/2)^2*(1/16)^2*secondLimit position) ≤
        -100 := by
    fin_cases position <;> norm_num [secondSlack, secondLimit] at ⊢ <;> nlinarith [nBound]
  rcases bad with badMean | badSecond
  · have bound := false_guard_bound p f n (1/16) (firstLimit position) (meanSlack position)
      (secondLimit position) secondSlack (1/64) (1/2)
      nonnegative normalized (by norm_num) bounded badMean
      (by norm_num) (by norm_num) (by norm_num) (by norm_num)
    have firstTail := Real.exp_le_exp.mpr firstExponent
    have secondTail := Real.exp_le_exp.mpr secondExponent
    exact bound.trans (by linarith)
  · have tail := lower_second_moment_tail p f n (1/16) (secondLimit position)
      secondSlack (1/2) nonnegative normalized (by norm_num) bounded
      (le_of_lt badSecond) (by norm_num) (by norm_num)
    have included : acceptedMass p f n (firstLimit position) (meanSlack position)
        (secondLimit position) secondSlack ≤
        upperBadMass p (fun value => -(f value)^2) n
          (-n*(secondLimit position-secondSlack)) := by
      unfold acceptedMass upperBadMass
      apply Finset.sum_le_sum
      intro sample _
      by_cases accepted : rowGuard f n position sample
      · have event : -n*(secondLimit position-secondSlack) ≤
            ∑ i : Fin n, -(f (sample i))^2 := by
          rw [Finset.sum_neg_distrib]
          simpa only [neg_mul] using neg_le_neg accepted.2
        simp only [rowGuard] at accepted
        simp only [accepted, event, ↓reduceIte]
        exact le_rfl
      · simp only [rowGuard] at accepted
        simp only [accepted, ↓reduceIte]
        split_ifs
        · exact Finset.prod_nonneg (fun i _ => nonnegative (sample i))
        · exact le_rfl
    have secondTail := Real.exp_le_exp.mpr secondExponent
    exact (included.trans tail).trans (by linarith [Real.exp_pos (-100)])

theorem false_interior_130 {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (sample : Ω → Fin 2 → Fin n → Byte) (p : Fin 2 → Byte → ℝ)
    (f : Fin 2 → Fin 255 → Byte → ℝ) (budget : minimumSamples ≤ n)
    (pNonnegative : ∀ position value, 0 ≤ p position value)
    (normalized : ∀ position, (∑ value : Byte, p position value) = 1)
    (bounded : ∀ position rival value, |f position rival value| ≤ 1/16)
    (marginal : ∀ position values,
      eventMass mass (fun outcome => sample outcome position = values) =
        RC4Affinity.sampleWeight (p position) values) :
    eventMass mass (fun outcome => allEvidence f n (sample outcome) ∧
      ¬Interior p f) ≤ (1/2 : ℝ)^130 := by
  let events : (Fin 2 × Fin 255) → Ω → Prop := fun pair outcome =>
    rowGuard (f pair.1 pair.2) n pair.1 (sample outcome pair.1) ∧
      (-firstLimit pair.1 < mean (p pair.1) (f pair.1 pair.2) ∨
       secondLimit pair.1 < mean (p pair.1)
         (fun value => (f pair.1 pair.2 value)^2))
  have one (pair : Fin 2 × Fin 255) :
      eventMass mass (events pair) ≤ 2*Real.exp (-100) := by
    by_cases bad : -firstLimit pair.1 < mean (p pair.1) (f pair.1 pair.2) ∨
        secondLimit pair.1 < mean (p pair.1)
          (fun value => (f pair.1 pair.2 value)^2)
    · have lifted := sample_event_pushforward mass
        (fun outcome => sample outcome pair.1) (p pair.1)
        (rowGuard (f pair.1 pair.2) n pair.1) (marginal pair.1)
      simp only [events, bad, and_true]
      rw [lifted]
      exact row_false_interior_100 (p pair.1) (f pair.1 pair.2) n pair.1 budget
        (pNonnegative pair.1) (normalized pair.1)
        (bounded pair.1 pair.2) bad
    · simp only [events, eventMass, bad, and_false, ite_false, Finset.sum_const_zero]
      positivity
  have included : eventMass mass (fun outcome => allEvidence f n (sample outcome) ∧
      ¬Interior p f) ≤ eventMass mass (fun outcome => ∃ pair, events pair outcome) := by
    apply event_mass_mono mass nonnegative
    rintro outcome ⟨guards, notInterior⟩
    have bad : ∃ position : Fin 2, ∃ rival : Fin 255,
        -firstLimit position < mean (p position) (f position rival) ∨
        secondLimit position < mean (p position)
          (fun value => (f position rival value)^2) := by
      by_contra noBad
      apply notInterior
      constructor
      · intro position rival
        have h : ¬(-firstLimit position < mean (p position) (f position rival)) := by
          intro badMean
          exact noBad ⟨position, rival, Or.inl badMean⟩
        convert le_of_not_gt h using 1 <;>
          fin_cases position <;> norm_num [firstLimit, RC4ScoreMomentTotalTail.radius]
      · intro position rival
        have h : ¬(secondLimit position < mean (p position)
            (fun value => (f position rival value)^2)) := by
          intro badSecond
          exact noBad ⟨position, rival, Or.inr badSecond⟩
        convert le_of_not_gt h using 1 <;>
          fin_cases position <;> norm_num [secondLimit,
            RC4ScoreMomentTotalTail.radius, RC4ScoreMoment.varianceCap]
    obtain ⟨position, rival, wrong⟩ := bad
    exact ⟨(position,rival), guards position rival, wrong⟩
  apply (included.trans (event_mass_le_union mass nonnegative events)).trans
  calc
    _ ≤ ∑ _pair : Fin 2 × Fin 255, 2*Real.exp (-100) :=
      Finset.sum_le_sum (fun pair _ => one pair)
    _ = 1020*Real.exp (-100) := by simp; ring
    _ ≤ _ := calibration_union_budget_130

theorem uniform_key_false_interior_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω] [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin n → Ω → RC4Core.Key) (budget : minimumSamples ≤ n)
    (independent : iIndepFun keys μ) (measurable : ∀ i, Measurable (keys i))
    (uniform : ∀ i key, μ.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ)) :
    let sample := fun outcome position i => RC4Core.keyByte (keys i outcome)
      (RC4ReferenceCalibration.outputPosition position)
    μ.real {outcome | allEvidence RC4ScoreMomentReference.normalizedWeights n
      (sample outcome) ∧
      ¬Interior RC4ReferenceCalibration.uniformKeyPopulation
        RC4ScoreMomentReference.normalizedWeights} ≤ (1/2 : ℝ)^130 := by
  dsimp only
  rw [← RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply false_interior_130 _ (fun _ => measureReal_nonneg) _
    RC4ReferenceCalibration.uniformKeyPopulation
    RC4ScoreMomentReference.normalizedWeights budget
    (fun position => RC4UniformBias.byte_probability_nonnegative _)
    (fun position => RC4UniformBias.byte_probability_normalized _)
    RC4ScoreMomentReference.normalized_weights_bounded
  intro position values
  rw [RC4ReferenceSampler.event_mass_eq_measure_real μ]
  apply RC4ReferenceSampler.product_byte_sequence_law μ _
    (independent.comp (fun _ key => RC4Core.keyByte key
      (RC4ReferenceCalibration.outputPosition position))
      (fun _ => measurable_of_finite _))
  intro i value
  exact RC4UniformKeyMeasure.key_byte_law_of_uniform_key μ (keys i) (measurable i)
    (uniform i) (RC4ReferenceCalibration.outputPosition position) value

/-- The exact integer histogram guard implemented by Python and C# has the
same false-certification bound under fresh independent uniform keys. -/
theorem uniform_key_integer_guard_false_interior_130
    {Ω : Type*} [Fintype Ω] [MeasurableSpace Ω] [MeasurableSingletonClass Ω]
    (μ : Measure Ω) [IsProbabilityMeasure μ]
    (keys : Fin n → Ω → RC4Core.Key) (budget : minimumSamples ≤ n)
    (independent : iIndepFun keys μ) (measurable : ∀ i, Measurable (keys i))
    (uniform : ∀ i key, μ.real {outcome | keys i outcome = key} =
      1 / (Fintype.card RC4Core.Key : ℝ)) :
    let sample := fun outcome position i => RC4Core.keyByte (keys i outcome)
      (RC4ReferenceCalibration.outputPosition position)
    μ.real {outcome | allIntegerEvidence n (sample outcome) ∧
      ¬Interior RC4ReferenceCalibration.uniformKeyPopulation
        RC4ScoreMomentReference.normalizedWeights} ≤ (1/2 : ℝ)^130 := by
  dsimp only
  simpa only [all_integer_evidence_iff] using
    uniform_key_false_interior_130 μ keys budget independent measurable uniform

end
end Cryptopals.RC4EmpiricalInterior
