import SEAObservationStepContext

set_option autoImplicit false
set_option Elab.async false

/-! Generated auxiliary/curve domains exclude propagated fast-observation
errors even in unchecked mode. Ordinary algorithmic unavailability remains
some none and is handled by the actual exact fallback. No fast availability
or successful observation is assumed. -/
namespace Cryptopals.SEAObservationFastSafety

open SEAObservationStepContext SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

attribute [local irreducible] SEAElkiesParentJInverseWork.compute SEAElkiesParentSpecialJWork.compute
  SEAElkiesGeneratedSpecializationWork.compute SEAElkiesFixedRootWork.compute
  SEAElkiesRootExtractionWork.compute SEAElkiesRegularAttemptWork.compute
  SEAElkiesParentPreludeWork.compute SEAElkiesRelationPrefixWork.compute SEAElkiesFixedPrefixWork.compute
  SEAElkiesRootPrefixWork.compute SEAElkiesParentLoopWork.compute SEAAtkinParentPreludeWork.compute
  SEAAtkinDegreeWork.compute SEAAtkinWholeProgram.compute SEAAtkinCandidatePublicWork.compute

theorem generated_header (config : Configuration p) (step : Auxiliary p) :
    (SEAMembershipHeaderWork.compute config.csharp p step.ell).accepted = true := by
  have field := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  have large : 3 ≤ step.ell := by change 3 ≤ 2*step.m+1; have := step.positive; omega
  have characteristic : p % step.ell ≠ 0 := by
    intro zero
    have same := (Nat.dvd_prime_two_le (Fact.out : Nat.Prime p) (by omega : 2 ≤ step.ell)).mp
      (Nat.dvd_of_mod_eq_zero zero)
    apply step.primeToField
    change (step.ell : ZMod p) = 0
    rw [same]
    exact ZMod.natCast_self p
  exact (SEAMembershipHeaderWork.accepted_iff config.csharp p step.ell).mpr
    ⟨by omega, large, step.prime, characteristic⟩

theorem generated_curve (config : Configuration p) :
    (SEAElkiesCheckedGuards.curve config.csharp p config.a config.b).accepted = true := by
  have field := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  exact (SEAElkiesCheckedGuards.curve_accepted_iff config.csharp p (by omega) config.a config.b).mpr field.2

theorem elkies_prelude_no_error (config : Configuration p) (step : Auxiliary p) :
    (SEAElkiesParentPreludeWork.compute config.csharp p step.ell config.a config.b).result ≠ none := by
  have header := generated_header config step
  have smooth := generated_curve config
  obtain ⟨j, inverse⟩ := SEAElkiesParentPreludeWork.reached_inverse_exists config.csharp p config.a config.b smooth
  unfold SEAElkiesParentPreludeWork.compute
  simp only [header, smooth, ite_true]
  split
  · simp only [inverse]
    split <;> simp
  · simp

theorem atkin_prelude_no_error (config : Configuration p) (step : Auxiliary p) :
    (SEAAtkinParentPreludeWork.compute config.csharp p step.ell config.a config.b).result ≠ none := by
  have header := generated_header config step
  have smooth := generated_curve config
  obtain ⟨j, inverse⟩ := SEAElkiesParentPreludeWork.reached_inverse_exists config.csharp p config.a config.b smooth
  unfold SEAAtkinParentPreludeWork.compute
  simp only [header, smooth, ite_true]
  rw [show SEAAtkinParentPreludeWork.denominator config.csharp p config.a config.b =
    SEAElkiesParentPreludeWork.denominator config.csharp p config.a config.b from rfl]
  rw [inverse]
  dsimp only
  split <;> simp

theorem elkies_parent_no_error (config : Configuration p) (step : Auxiliary p) :
    (SEAElkiesParentLoopWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result ≠ none := by
  have relation : (SEAElkiesRelationPrefixWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result ≠ none := by
    have safe := elkies_prelude_no_error config step
    unfold SEAElkiesRelationPrefixWork.compute
    dsimp only
    split
    · exact False.elim (safe (by assumption))
    · simp
    · split <;> simp
  have fixed : (SEAElkiesFixedPrefixWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result ≠ none := by
    unfold SEAElkiesFixedPrefixWork.compute
    dsimp only
    split
    · exact False.elim (relation (by assumption))
    · simp
    · simp
  have rooted : (SEAElkiesRootPrefixWork.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result ≠ none := by
    unfold SEAElkiesRootPrefixWork.compute
    dsimp only
    split
    · exact False.elim (fixed (by assumption))
    · simp
    · split <;> simp
  unfold SEAElkiesParentLoopWork.compute
  dsimp only
  split
  · exact False.elim (rooted (by assumption))
  · simp
  · simp

theorem atkin_parent_no_error (config : Configuration p) (step : Auxiliary p) :
    (SEAAtkinParentProgram.compute config.csharp p step.ell config.a config.b
      config.integerRelation config.verification config.route).result ≠ none := by
  have safe := atkin_prelude_no_error config step
  unfold SEAAtkinParentProgram.compute
  dsimp only
  split
  · exact False.elim (safe (by assumption))
  · simp
  · rename_i j before
    split
    · simp
    · rename_i value made
      split
      · simp
      · rename_i order degree
        split
        · have domain := SEAAtkinParentPreludeMeaning.returned_domain config.csharp p step.ell config.a config.b j before
          have conditions := SEAAtkinDegreeMeaning.accepted_conditions config.csharp p step.ell
            (SEAAtkinParentGeneratedWork.degreeInput config.csharp p step.ell config.integerRelation
              config.verification config.route j value made) (by omega) order degree
          have determinant : (p : Int) % (step.ell : Int) ≠ 0 := by exact_mod_cast domain.1.2.2.2
          have header := (SEAAtkinCandidateHeaderWork.accepted_iff config.csharp step.ell (p : Int) order).mpr
            ⟨domain.1.2.1, domain.1.2.2.1, determinant, by omega, conditions.2.2.2.1⟩
          have candidates : (SEAAtkinCandidatePublicWork.compute config.csharp step.ell (p : Int) order).values ≠ none := by
            simp only [SEAAtkinCandidatePublicWork.compute, header, ite_true, ne_eq, reduceCtorEq, not_false_eq_true]
          split
          · exact False.elim (candidates (by assumption))
          · split <;> simp
        · simp

theorem fast_no_error (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    (fast config step ordinary).result ≠ none := by
  have firstSafe := elkies_parent_no_error config step
  have secondSafe := atkin_parent_no_error config step
  unfold fast SEAObservationFastProgram.compute
  dsimp only
  split
  · exact False.elim (firstSafe (by assumption))
  · simp
  · split
    · split
      · cases second : (SEAAtkinParentProgram.compute config.csharp p step.ell config.a config.b
            config.integerRelation config.verification config.route).result with
        | none => exact False.elim (secondSafe second)
        | some answer => cases answer <;> simp [SEAObservationFastProgram.atkinResult, SEAObservationFastProgram.caught]
      · simp
    · simp

end Cryptopals.SEAObservationFastSafety
