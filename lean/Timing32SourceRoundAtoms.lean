import Timing32SourceAtomLaw

/-! The independent four-word observations for any fixed sequence of 1,025
candidate visit slots form a uniform table of pair atoms. Random shuffle
orders can be mixed over this conditional law in a later step. -/
namespace Cryptopals.NoisyTimingBudget

open ProbabilityTheory

abbrev SourceCandidateFourTable (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :=
  ∀ visit : SourceCandidateVisit,
    Fin (sourceWideBound (sourceCandidateDraw position slots visit))


def sourceCandidateFourTable (table : SourceResidueTable)
    (position : Fin 20) (slots : Fin 1025 → Fin 256) :
    SourceCandidateFourTable position slots :=
  fun visit => table (sourceCandidateDraw position slots visit)


theorem source_candidate_four_table_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      sourceCandidateFourTable table position slots)
      (uniformOn (Set.univ : Set (SourceCandidateFourTable position slots)))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have law := source_candidate_rounds_law position slots
  rw [← bounded_uniform_table_is_pi
    (fun visit : SourceCandidateVisit =>
      sourceWideBound (sourceCandidateDraw position slots visit))] at law
  exact law


def sourceCandidateFourCurryEquiv (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    SourceCandidateFourTable position slots ≃
      (∀ round : Fin 1025,
        SourcePairFourTable position round (slots round)) where
  toFun four round sideWord := four (round, sideWord)
  invFun rounds visit := rounds visit.1 visit.2
  left_inv four := by
    funext visit
    cases visit
    rfl
  right_inv rounds := by
    funext round sideWord
    rfl


def sourceCandidateAtomEquiv (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    SourceCandidateFourTable position slots ≃
      (Fin 1025 → TimingPairAtom) :=
  (sourceCandidateFourCurryEquiv position slots).trans
    (Equiv.piCongrRight fun round =>
      sourcePairFourEquiv position round (slots round))


theorem source_candidate_atoms_from_four (table : SourceResidueTable)
    (position : Fin 20) (slots : Fin 1025 → Fin 256) :
    sourceCandidateAtomEquiv position slots
        (sourceCandidateFourTable table position slots) =
      (fun round => sourcePairAtom table position round (slots round)) := by
  funext round
  exact (source_pair_atom_from_four table position round (slots round)).symm


theorem source_candidate_atoms_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      fun round => sourcePairAtom table position round (slots round))
      (uniformOn (Set.univ : Set (Fin 1025 → TimingPairAtom)))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have fourLaw := source_candidate_four_table_law position slots
  have atomLaw := finite_uniform_equiv_hasLaw
    (sourceCandidateAtomEquiv position slots) (by fun_prop)
  have composed := atomLaw.fun_comp fourLaw
  have same : (fun table : SourceResidueTable =>
      sourceCandidateAtomEquiv position slots
        (sourceCandidateFourTable table position slots)) =
      (fun table => fun round =>
        sourcePairAtom table position round (slots round)) := by
    funext table
    exact source_candidate_atoms_from_four table position slots
  rw [same] at composed
  exact composed


theorem source_candidate_atoms_product_law (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    HasLaw (fun table : SourceResidueTable =>
      fun round => sourcePairAtom table position round (slots round))
      (MeasureTheory.Measure.pi fun _round : Fin 1025 =>
        uniformOn (Set.univ : Set TimingPairAtom))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  have law := source_candidate_atoms_law position slots
  rw [show (Set.univ : Set (Fin 1025 → TimingPairAtom)) =
    Set.univ.pi (fun _round : Fin 1025 =>
      (Set.univ : Set TimingPairAtom)) by ext; simp] at law
  rw [uniformOn_pi] at law
  exact law


set_option linter.style.haveILetI false in
theorem source_candidate_atoms_independent (position : Fin 20)
    (slots : Fin 1025 → Fin 256) :
    iIndepFun (fun round (table : SourceResidueTable) =>
      sourcePairAtom table position round (slots round))
      (uniformOn (Set.univ : Set SourceResidueTable)) := by
  letI : MeasureTheory.IsProbabilityMeasure
      (uniformOn (Set.univ : Set SourceResidueTable)) :=
    (source_candidate_atoms_product_law position slots).isProbabilityMeasure
  apply (iIndepFun_iff_map_fun_eq_pi_map (by intro round; fun_prop)).2
  rw [(source_candidate_atoms_product_law position slots).map_eq]
  congr 1
  funext round
  exact (source_pair_atom_law position round (slots round)).map_eq.symm

end Cryptopals.NoisyTimingBudget
