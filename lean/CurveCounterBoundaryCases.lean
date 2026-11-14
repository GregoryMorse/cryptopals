import SEAObservationStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Strict accepted kernel domains are local guards, not a universal
restriction on the generated auxiliary list. Small fields and auxiliaries
at/above the characteristic take the actual paid exact fallback. -/
namespace Cryptopals.CurveCounterBoundaryCases

open SEAObservationStepContext SchoofPrimeResidue

theorem small_kernel_rejected (csharp : Bool) (p ell : Nat) (small : p≤7) :
    (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted=false := by
  apply Bool.eq_false_iff.mpr
  intro accepted
  have := (SEAElkiesParentBoundaryWork.accepted_iff csharp p ell).mp accepted
  omega

theorem large_auxiliary_rejected (csharp : Bool) (p ell : Nat) (large : p≤ell) :
    (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted=false := by
  apply Bool.eq_false_iff.mpr
  intro accepted
  have := (SEAElkiesParentBoundaryWork.accepted_iff csharp p ell).mp accepted
  omega

theorem accepted_kernel_domain (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (accepted : (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted=true) :
    7<p ∧ ell<p ∧ ∀ (index : Nat), 0 < index → index ≤ max 7 ell → (index : ZMod p)≠0 := by
  have valid := (SEAElkiesParentBoundaryWork.accepted_iff csharp p ell).mp accepted
  exact ⟨valid.1,valid.2,SEAElkiesParentBoundaryWork.local_denominator_nonzero csharp p ell accepted⟩

variable {p : Nat} [Fact (Nat.Prime p)]

theorem boundary_fast_defers (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (rejected : (SEAElkiesParentBoundaryWork.compute config.csharp p step.ell).accepted=false) :
    (fast config step ordinary).result=some none := by
  have curveDomain := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  have different : step.ell≠p := by
    intro same
    have nonzero := step.primeToField
    change (step.ell : ZMod p)≠0 at nonzero
    exact nonzero (by rw [same]; exact (ZMod.natCast_eq_zero_iff p p).mpr (dvd_refl p))
  have level : 3≤step.ell := by have := step.positive; unfold Auxiliary.ell; omega
  have header := SEAMembershipHeaderWork.accepts_valid config.csharp p step.ell (by omega) level step.prime different
  have curve := (SEAElkiesCheckedGuards.curve_accepted_iff config.csharp p (by omega) config.a config.b).mpr curveDomain.2
  have prelude : (SEAElkiesParentPreludeWork.compute config.csharp p step.ell config.a config.b).result=some none := by
    rw [SEAElkiesParentPreludeWork.boundary_deferral_prefix _ _ _ _ _ header curve rejected]
  have relation : (SEAElkiesRelationPrefixWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result=some none := by
    rw [SEAElkiesRelationPrefixWork.ordinary_deferral_prefix _ _ _ _ _ _ _ _ prelude]
  have fixed : (SEAElkiesFixedPrefixWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result=some none := by
    unfold SEAElkiesFixedPrefixWork.compute
    dsimp only
    split
    · rename_i failed; rw [relation] at failed; cases failed
    · rfl
    · rename_i value returned; rw [relation] at returned; cases returned
  have root : (SEAElkiesRootPrefixWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result=some none := by
    simp only [SEAElkiesRootPrefixWork.compute,fixed]
  have first : (SEAElkiesParentLoopWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result=some none := by
    unfold SEAElkiesParentLoopWork.compute
    dsimp only
    split
    · rename_i failed; rw [root] at failed; cases failed
    · rfl
    · rename_i value returned; rw [root] at returned; cases returned
  unfold fast SEAObservationFastProgram.compute
  simp only [first,rejected,Bool.false_eq_true,ite_false]
  split <;> rfl

theorem boundary_exact_completion (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (rejected : (SEAElkiesParentBoundaryWork.compute config.csharp p step.ell).accepted=false) :
    (∃ observed, (SEAObservationStepProgram.compute config step ordinary).result=some observed) ∧
      (SEAObservationStepProgram.compute config step ordinary).exactCalls=1 ∧
      (SEAObservationStepProgram.compute config step ordinary).work+
        (SEAObservationStepProgram.compute config step ordinary).retained≤SEAObservationStepWork.budget config step := by
  have deferred := boundary_fast_defers config step ordinary rejected
  have exactResult := SEAObservationStepMeaning.with_exact_result config step (fast config step ordinary).work none
  have exactCalls := SEAObservationStepProgram.with_exact_one_call config step (fast config step ordinary).work none
  have cost := SEAObservationStepWork.complete_cost config step ordinary
  rw [SEAObservationStepProgram.fallback_reuses_exact config step ordinary deferred]
  exact ⟨⟨_,exactResult⟩,exactCalls,by simpa only [SEAObservationStepProgram.fallback_reuses_exact config step ordinary deferred] using cost⟩

theorem small_field_completion (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) (small : p≤7) :
    (∃ observed, (SEAObservationStepProgram.compute config step ordinary).result=some observed) ∧
      (SEAObservationStepProgram.compute config step ordinary).exactCalls=1 ∧
      (SEAObservationStepProgram.compute config step ordinary).work+
        (SEAObservationStepProgram.compute config step ordinary).retained≤SEAObservationStepWork.budget config step :=
  boundary_exact_completion config step ordinary (small_kernel_rejected config.csharp p step.ell small)

theorem at_or_above_completion (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) (large : p≤step.ell) :
    (∃ observed, (SEAObservationStepProgram.compute config step ordinary).result=some observed) ∧
      (SEAObservationStepProgram.compute config step ordinary).exactCalls=1 ∧
      (SEAObservationStepProgram.compute config step ordinary).work+
        (SEAObservationStepProgram.compute config step ordinary).retained≤SEAObservationStepWork.budget config step :=
  boundary_exact_completion config step ordinary (large_auxiliary_rejected config.csharp p step.ell large)

end Cryptopals.CurveCounterBoundaryCases
