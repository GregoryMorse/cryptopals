import Timing32SourceStreamSplit

/-! Average the fixed-slot timing tail over the independent Fisher–Yates
stream. The order distribution itself need not be uniform. -/
namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory MeasureTheory

private theorem product_section_bound_real
    {A B : Type*} [MeasurableSpace A] [MeasurableSpace B]
    (μ : Measure A) (ν : Measure B)
    [IsProbabilityMeasure μ] [IsProbabilityMeasure ν]
    (event : Set (A × B)) (eventMeas : MeasurableSet event)
    (q : ℝ) (qNonneg : 0 ≤ q)
    (sectionBound : ∀ b : B,
      μ.real {a : A | (a, b) ∈ event} ≤ q) :
    (μ.prod ν).real event ≤ q := by
  have sectionENN (b : B) :
      μ ((fun a : A => (a, b)) ⁻¹' event) ≤ ENNReal.ofReal q := by
    have finite : μ ((fun a : A => (a, b)) ⁻¹' event) ≠ ⊤ :=
      measure_ne_top μ _
    calc
      μ ((fun a : A => (a, b)) ⁻¹' event) =
          ENNReal.ofReal
            (μ ((fun a : A => (a, b)) ⁻¹' event)).toReal :=
        (ENNReal.ofReal_toReal finite).symm
      _ ≤ ENNReal.ofReal q :=
        ENNReal.ofReal_le_ofReal (sectionBound b)
  have productENN : μ.prod ν event ≤ ENNReal.ofReal q := by
    rw [Measure.prod_apply_symm eventMeas]
    calc
      _ ≤ ∫⁻ b, ENNReal.ofReal q ∂ν :=
        lintegral_mono fun b => sectionENN b
      _ = ENNReal.ofReal q := by simp
  have realBound := ENNReal.toReal_mono (by simp) productENN
  simpa only [measureReal_def, ENNReal.toReal_ofReal qNonneg] using realBound


set_option linter.style.haveILetI false in
theorem source_lower_shuffle_mixed_majority_le_2pow_143
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    ((uniformOn (Set.univ : Set SourceNoiseStream)).prod
      (uniformOn (Set.univ : Set SourceShuffleStream))).real
        {pair | sourceNoiseLowerBadCount pair.1 position
          (sourceCandidateVisitSlots pair.2 position candidate) ∈
            majorityCountSet} ≤ (1 / 2 : ℝ) ^ 143 := by
  letI : Nonempty SourceNoiseStream := ⟨zeroNoiseStream⟩
  letI : Nonempty SourceShuffleStream := ⟨zeroShuffleStream⟩
  apply product_section_bound_real
    (uniformOn (Set.univ : Set SourceNoiseStream))
    (uniformOn (Set.univ : Set SourceShuffleStream))
    _ (Set.finite_univ.subset (Set.subset_univ _)).measurableSet
    ((1 / 2 : ℝ) ^ 143) (by positivity)
  intro shuffle
  exact le_of_lt (source_noise_lower_bad_majority_lt_2pow_143
    position (sourceCandidateVisitSlots shuffle position candidate))


set_option linter.style.haveILetI false in
theorem source_upper_shuffle_mixed_majority_le_2pow_143
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    ((uniformOn (Set.univ : Set SourceNoiseStream)).prod
      (uniformOn (Set.univ : Set SourceShuffleStream))).real
        {pair | sourceNoiseUpperBadCount pair.1 position
          (sourceCandidateVisitSlots pair.2 position candidate) ∈
            majorityCountSet} ≤ (1 / 2 : ℝ) ^ 143 := by
  letI : Nonempty SourceNoiseStream := ⟨zeroNoiseStream⟩
  letI : Nonempty SourceShuffleStream := ⟨zeroShuffleStream⟩
  apply product_section_bound_real
    (uniformOn (Set.univ : Set SourceNoiseStream))
    (uniformOn (Set.univ : Set SourceShuffleStream))
    _ (Set.finite_univ.subset (Set.subset_univ _)).measurableSet
    ((1 / 2 : ℝ) ^ 143) (by positivity)
  intro shuffle
  exact le_of_lt (source_noise_upper_bad_majority_lt_2pow_143
    position (sourceCandidateVisitSlots shuffle position candidate))


theorem source_lower_candidate_stream_tail_le_2pow_143
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      {table | sourceNoiseLowerBadCount (sourceNoiseStream table) position
        (sourceCandidateVisitSlots (sourceShuffleStream table)
          position candidate) ∈ majorityCountSet} ≤
        (1 / 2 : ℝ) ^ 143 := by
  calc
    _ = ((uniformOn (Set.univ : Set SourceNoiseStream)).prod
          (uniformOn (Set.univ : Set SourceShuffleStream))).real
        {pair | sourceNoiseLowerBadCount pair.1 position
          (sourceCandidateVisitSlots pair.2 position candidate) ∈
            majorityCountSet} :=
      source_streams_joint_law.measureReal_eq
        (p := fun pair => sourceNoiseLowerBadCount pair.1 position
          (sourceCandidateVisitSlots pair.2 position candidate) ∈
            majorityCountSet)
        ((Set.finite_univ.subset (Set.subset_univ _)).measurableSet)
    _ ≤ _ := source_lower_shuffle_mixed_majority_le_2pow_143
      position candidate


theorem source_upper_candidate_stream_tail_le_2pow_143
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      {table | sourceNoiseUpperBadCount (sourceNoiseStream table) position
        (sourceCandidateVisitSlots (sourceShuffleStream table)
          position candidate) ∈ majorityCountSet} ≤
        (1 / 2 : ℝ) ^ 143 := by
  calc
    _ = ((uniformOn (Set.univ : Set SourceNoiseStream)).prod
          (uniformOn (Set.univ : Set SourceShuffleStream))).real
        {pair | sourceNoiseUpperBadCount pair.1 position
          (sourceCandidateVisitSlots pair.2 position candidate) ∈
            majorityCountSet} :=
      source_streams_joint_law.measureReal_eq
        (p := fun pair => sourceNoiseUpperBadCount pair.1 position
          (sourceCandidateVisitSlots pair.2 position candidate) ∈
            majorityCountSet)
        ((Set.finite_univ.subset (Set.subset_univ _)).measurableSet)
    _ ≤ _ := source_upper_shuffle_mixed_majority_le_2pow_143
      position candidate


def sourceTableCandidateSlots (table : SourceResidueTable)
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    Fin 1025 → Fin 256 :=
  fun round => (sourcePositionOrders table position round).symm candidate


theorem source_table_candidate_slots_projection
    (table : SourceResidueTable) (position : Fin 20)
    (candidate : Cryptopals.FixedXor.Byte) :
    sourceTableCandidateSlots table position candidate =
      sourceCandidateVisitSlots (sourceShuffleStream table)
        position candidate := by
  funext round
  exact source_candidate_visit_slots_projection table position candidate round


noncomputable def sourceLowerCandidateBadCount
    (table : SourceResidueTable) (position : Fin 20)
    (candidate : Cryptopals.FixedXor.Byte) : ℕ :=
  Set.ncard {round : Fin 1025 | lowerAtomBad
    (sourcePairAtom table position round
      (sourceTableCandidateSlots table position candidate round))}


noncomputable def sourceUpperCandidateBadCount
    (table : SourceResidueTable) (position : Fin 20)
    (candidate : Cryptopals.FixedXor.Byte) : ℕ :=
  Set.ncard {round : Fin 1025 | upperAtomBad
    (sourcePairAtom table position round
      (sourceTableCandidateSlots table position candidate round))}


theorem source_lower_candidate_bad_count_projection
    (table : SourceResidueTable) (position : Fin 20)
    (candidate : Cryptopals.FixedXor.Byte) :
    sourceLowerCandidateBadCount table position candidate =
      sourceNoiseLowerBadCount (sourceNoiseStream table) position
        (sourceCandidateVisitSlots (sourceShuffleStream table)
          position candidate) := by
  unfold sourceLowerCandidateBadCount
  rw [source_lower_bad_count_noise_projection,
    source_table_candidate_slots_projection]


theorem source_upper_candidate_bad_count_projection
    (table : SourceResidueTable) (position : Fin 20)
    (candidate : Cryptopals.FixedXor.Byte) :
    sourceUpperCandidateBadCount table position candidate =
      sourceNoiseUpperBadCount (sourceNoiseStream table) position
        (sourceCandidateVisitSlots (sourceShuffleStream table)
          position candidate) := by
  unfold sourceUpperCandidateBadCount
  rw [source_upper_bad_count_noise_projection,
    source_table_candidate_slots_projection]


theorem source_lower_candidate_tail_le_2pow_143
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      {table | sourceLowerCandidateBadCount table position candidate ∈
        majorityCountSet} ≤ (1 / 2 : ℝ) ^ 143 := by
  convert source_lower_candidate_stream_tail_le_2pow_143
    position candidate using 1
  congr 1


theorem source_upper_candidate_tail_le_2pow_143
    (position : Fin 20) (candidate : Cryptopals.FixedXor.Byte) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      {table | sourceUpperCandidateBadCount table position candidate ∈
        majorityCountSet} ≤ (1 / 2 : ℝ) ^ 143 := by
  convert source_upper_candidate_stream_tail_le_2pow_143
    position candidate using 1
  congr 1

end Cryptopals.NoisyTimingBudget
