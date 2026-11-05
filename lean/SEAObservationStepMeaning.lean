import SEAObservationStepProgram

set_option autoImplicit false
set_option Elab.async false

/-! Original-curve meaning and the exact cache result of one source step.
Verified completion derives its independently executed residue and never
assumes a successful fast proposal or favorable candidate transcript. -/
namespace Cryptopals.SEAObservationStepMeaning

open SEAObservationStepContext SEAObservationStepProgram SchoofPrimeResidue

variable {p : Nat} [Fact (Nat.Prime p)]

def Candidates (config : Configuration p) (step : Auxiliary p) (values : List Int) : Prop :=
  values ≠ [] ∧ values.Nodup ∧ values.length ≤ step.ell ∧ residue config step ∈ values ∧
    ∀ value ∈ values, 0 ≤ value ∧ value < (step.ell : Int)

def Good (config : Configuration p) (step : Auxiliary p)
    (observed : SEAControllerFallback.Observation) : Prop :=
  observed.ell = (step.ell : Int) ∧ Candidates config step observed.candidates

theorem singleton_good (config : Configuration p) (step : Auxiliary p) :
    Candidates config step [residue config step] := by
  refine ⟨by simp, by simp, ?_, by simp, ?_⟩
  · simp only [List.length_singleton]
    have := auxiliary_positive step
    omega
  · intro value member
    rw [List.mem_singleton.mp member]
    exact residue_canonical config step

theorem fast_good (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (value : SEAObservationFastProgram.Value)
    (returned : (fast config step ordinary).result = some (some value)) :
    Good config step (SEAObservationFastProgram.observation step.ell value) :=
  fast_proposal config step ordinary value returned

theorem certified_good (config : Configuration p) (step : Auxiliary p) (values : List Int)
    (count : values.length ≤ step.ell) :
    Good config step (SEAObservationCertificationWork.compute config.csharp step.ell
      (residue config step) values).observation := by
  have positive := auxiliary_positive step
  have member := SEAObservationCertificationWork.contains_actual config.csharp step.ell positive
    (trace config) (residue config step) values rfl
  refine ⟨SEAObservationCertificationWork.modulus_preserved _ _ _ _,
    List.ne_nil_of_mem member, SEAObservationCertificationWork.nodup _ _ _ _, ?_, member,
    SEAObservationCertificationWork.canonical _ _ positive _ _ (residue_canonical config step)⟩
  exact (SEAObservationCertificationWork.length_bound _ _ _ _).trans
    (Nat.max_le.mpr ⟨count, positive⟩)

theorem with_exact_result (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int)) :
    (withExact config step prefixWork proposal).result = some
      (if config.verifyObservations then
        (SEAObservationCertificationWork.compute config.csharp step.ell (residue config step)
          (proposal.getD [residue config step])).observation
       else ⟨step.ell, proposal.getD [residue config step]⟩) := by
  have natural := Int.toNat_of_nonneg (residue_canonical config step).1
  simp only [withExact, exact_result, natural]
  split <;> rfl

theorem with_exact_cached (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int)) :
    (withExact config step prefixWork proposal).cached =
      if config.verifyObservations then some (residue config step) else none := by
  have natural := Int.toNat_of_nonneg (residue_canonical config step).1
  simp only [withExact, exact_result, natural]
  split <;> rfl

theorem with_exact_good (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int))
    (sound : Candidates config step (proposal.getD [residue config step]))
    (observed : SEAControllerFallback.Observation)
    (returned : (withExact config step prefixWork proposal).result = some observed) :
    Good config step observed := by
  rw [with_exact_result] at returned
  have same := Option.some.inj returned
  rw [← same]
  split
  · exact certified_good config step _ sound.2.2.1
  · exact ⟨rfl, sound⟩

attribute [local irreducible] SEAObservationStepContext.fast SEAObservationStepContext.exact

theorem returned_good (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (observed : SEAControllerFallback.Observation)
    (returned : (compute config step ordinary).result = some observed) :
    Good config step observed := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · cases returned
  · exact with_exact_good config step _ none (singleton_good config step) observed returned
  · rename_i value accepted
    have good := fast_good config step ordinary value accepted
    split at returned
    · exact with_exact_good config step _ (some _) good.2 observed returned
    · have same := Option.some.inj returned
      exact same ▸ good

theorem returned_cache_exact (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (value : Int) (cached : (compute config step ordinary).cached = some value) :
    value = residue config step := by
  unfold compute at cached
  dsimp only at cached
  split at cached
  · cases cached
  · rw [with_exact_cached] at cached
    split at cached
    · exact (Option.some.inj cached).symm
    · cases cached
  · split at cached
    · rename_i checked
      rw [with_exact_cached, ite_eq_left checked] at cached
      exact (Option.some.inj cached).symm
    · cases cached

theorem verified_cached (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (checked : config.verifyObservations = true) :
    (compute config step ordinary).cached = some (residue config step) := by
  have nonfail : (fast config step ordinary).result ≠ none := by
    unfold SEAObservationStepContext.fast
    rw [checked]
    exact SEAObservationFastProgram.verified_never_propagates _ _ _ _ _ _ _ _ _
  unfold compute
  dsimp only
  split
  · rename_i failed
    exact False.elim (nonfail failed)
  · simp only [with_exact_cached, checked, ite_true]
  · simp only [checked, ite_true, with_exact_cached]

theorem unchecked_cached (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (unchecked : config.verifyObservations = false) :
    (compute config step ordinary).cached = none := by
  unfold compute
  dsimp only
  split
  · rfl
  · simp only [with_exact_cached, unchecked, Bool.false_eq_true, ite_false]
  · simp only [unchecked, Bool.false_eq_true, ite_false]

theorem verified_complete (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (checked : config.verifyObservations = true) :
    ∃ observed, (compute config step ordinary).result = some observed ∧ Good config step observed ∧
      (compute config step ordinary).cached = some (residue config step) ∧
      (compute config step ordinary).exactCalls = 1 := by
  have nonfail : (fast config step ordinary).result ≠ none := by
    unfold SEAObservationStepContext.fast
    rw [checked]
    exact SEAObservationFastProgram.verified_never_propagates _ _ _ _ _ _ _ _ _
  have defined : (compute config step ordinary).result ≠ none := by
    unfold compute
    dsimp only
    split
    · rename_i failed
      exact False.elim (nonfail failed)
    · rw [with_exact_result]
      exact Option.some_ne_none _
    · simp only [checked, ite_true, with_exact_result]
      exact Option.some_ne_none _
  cases found : (compute config step ordinary).result with
  | none => exact False.elim (defined found)
  | some observed =>
      exact ⟨observed, rfl, returned_good config step ordinary observed found,
        verified_cached config step ordinary checked, verified_one_exact_call config step ordinary checked⟩

end Cryptopals.SEAObservationStepMeaning
