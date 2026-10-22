import Timing32AtomBernoulli

/-! A fixed candidate visit slot in every round gives independent Bernoulli
tail indicators with the exact per-pair parameter. -/
namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory MeasureTheory
open scoped unitInterval ProbabilityTheory

private theorem atom_table_bad_rounds_law
    (bad : TimingPairAtom → Prop) (p : unitInterval)
    (oneLaw : HasLaw bad (Ber(True, False, p))
      (uniformOn (Set.univ : Set TimingPairAtom))) :
    HasLaw (fun atoms : Fin 1025 → TimingPairAtom =>
      fun round => bad (atoms round))
      (Measure.pi fun _round : Fin 1025 => Ber(True, False, p))
      (Measure.pi fun _round : Fin 1025 =>
        uniformOn (Set.univ : Set TimingPairAtom)) := by
  refine ⟨(measurable_of_finite _).aemeasurable, ?_⟩
  rw [Measure.pi_map_pi (fun _round => oneLaw.aemeasurable)]
  congr 1
  funext round
  exact oneLaw.map_eq


theorem source_lower_bad_rounds_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      fun round => lowerAtomBad
        (sourcePairAtom table position round (slots round)))
      (Measure.pi fun _round : Fin 1025 =>
        Ber(True, False, lowerModelP))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  exact (atom_table_bad_rounds_law lowerAtomBad lowerModelP
    lower_atom_bad_bernoulli).fun_comp
      (source_candidate_atoms_product_law position slots)


theorem source_upper_bad_rounds_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      fun round => upperAtomBad
        (sourcePairAtom table position round (slots round)))
      (Measure.pi fun _round : Fin 1025 =>
        Ber(True, False, upperModelP))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  exact (atom_table_bad_rounds_law upperAtomBad upperModelP
    upper_atom_bad_bernoulli).fun_comp
      (source_candidate_atoms_product_law position slots)


private theorem fin_round_setBernoulli_eq_pi (p : unitInterval) :
    setBernoulli (Set.univ : Set (Fin 1025)) p =
      (Measure.pi fun _round : Fin 1025 => Ber(True, False, p)).map
        (fun flags : Fin 1025 → Prop => {round | flags round}) := by
  rw [setBernoulli_eq_map, Measure.infinitePi_eq_pi]
  simp


private theorem fin_round_bernoulli_count_eq_binomial
    (p : unitInterval) :
    (setBernoulli (Set.univ : Set (Fin 1025)) p).map Set.ncard =
      Bin(1025, p) := by
  apply Measure.ext_of_singleton
  intro count
  rw [map_ncard_setBernoulli_singleton Set.finite_univ,
    binomial_singleton]
  simp


theorem source_lower_bad_set_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      {round : Fin 1025 | lowerAtomBad
        (sourcePairAtom table position round (slots round))})
      (setBernoulli (Set.univ : Set (Fin 1025)) lowerModelP)
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have roundLaw := source_lower_bad_rounds_law position slots
  rw [fin_round_setBernoulli_eq_pi]
  exact (hasLaw_map (by fun_prop)).fun_comp roundLaw


theorem source_upper_bad_set_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      {round : Fin 1025 | upperAtomBad
        (sourcePairAtom table position round (slots round))})
      (setBernoulli (Set.univ : Set (Fin 1025)) upperModelP)
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have roundLaw := source_upper_bad_rounds_law position slots
  rw [fin_round_setBernoulli_eq_pi]
  exact (hasLaw_map (by fun_prop)).fun_comp roundLaw


theorem source_lower_bad_count_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      (Set.ncard {round : Fin 1025 | lowerAtomBad
        (sourcePairAtom table position round (slots round))}))
      Bin(1025, lowerModelP)
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have law := (hasLaw_map (by fun_prop : AEMeasurable Set.ncard
    (setBernoulli (Set.univ : Set (Fin 1025)) lowerModelP))).fun_comp
      (source_lower_bad_set_law position slots)
  rw [fin_round_bernoulli_count_eq_binomial] at law
  exact law


theorem source_upper_bad_count_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      (Set.ncard {round : Fin 1025 | upperAtomBad
        (sourcePairAtom table position round (slots round))}))
      Bin(1025, upperModelP)
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have law := (hasLaw_map (by fun_prop : AEMeasurable Set.ncard
    (setBernoulli (Set.univ : Set (Fin 1025)) upperModelP))).fun_comp
      (source_upper_bad_set_law position slots)
  rw [fin_round_bernoulli_count_eq_binomial] at law
  exact law


theorem source_lower_bad_majority_lt_2pow_143 (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      {table | (Set.ncard {round : Fin 1025 | lowerAtomBad
        (sourcePairAtom table position round (slots round))}) ∈
          majorityCountSet} < (1 / 2 : ℝ) ^ 143 := by
  exact lower_count_tail_of_binomial_law
    (uniformOn (Set.univ : Set SourceResidueTable))
    (fun table => (Set.ncard {round : Fin 1025 | lowerAtomBad
      (sourcePairAtom table position round (slots round))}))
    (source_lower_bad_count_law position slots)


theorem source_upper_bad_majority_lt_2pow_143 (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    (uniformOn (Set.univ : Set SourceResidueTable)).real
      {table | (Set.ncard {round : Fin 1025 | upperAtomBad
        (sourcePairAtom table position round (slots round))}) ∈
          majorityCountSet} < (1 / 2 : ℝ) ^ 143 := by
  exact upper_count_tail_of_binomial_law
    (uniformOn (Set.univ : Set SourceResidueTable))
    (fun table => (Set.ncard {round : Fin 1025 | upperAtomBad
      (sourcePairAtom table position round (slots round))}))
    (source_upper_bad_count_law position slots)

end Cryptopals.NoisyTimingBudget
