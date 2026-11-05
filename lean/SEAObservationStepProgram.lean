import SEAObservationStepContext

set_option autoImplicit false
set_option Elab.async false

/-! One literal observation step. Exact fallback computes Schoof once and
reuses that value for verification; a successful fast proposal is checked
by one independent fresh Schoof call. Unchecked fast success needs no
exact call. Every aborted branch retains its already executed work. -/
namespace Cryptopals.SEAObservationStepProgram

open SEAObservationStepContext SchoofPrimeResidue

structure Report where
  result : Option SEAControllerFallback.Observation
  cached : Option Int
  work : Nat
  retained : Nat
  exactCalls : Nat

variable {p : Nat} [Fact (Nat.Prime p)]

noncomputable def withExact (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int)) : Report :=
  let manual := SEAObservationStepContext.exact config step
  match manual.result with
  | none => ⟨none, none, prefixWork + manual.work + 1, manual.retained, 1⟩
  | some value =>
      let candidates := proposal.getD [(value : Int)]
      if config.verifyObservations then
        let checked := SEAObservationCertificationWork.compute config.csharp step.ell value candidates
        ⟨some checked.observation, some value,
          prefixWork + manual.work + checked.work + 6, manual.retained, 1⟩
      else ⟨some ⟨step.ell, candidates⟩, none, prefixWork + manual.work + 4, manual.retained, 1⟩

noncomputable def compute (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) : Report :=
  let attempted := fast config step ordinary
  match attempted.result with
  | none => ⟨none, none, attempted.work + 1, 0, 0⟩
  | some none => withExact config step attempted.work none
  | some (some value) =>
      let observed := SEAObservationFastProgram.observation step.ell value
      if config.verifyObservations then withExact config step attempted.work (some observed.candidates)
      else ⟨some observed, none, attempted.work + 3, 0, 0⟩

attribute [local irreducible] SEAObservationStepContext.fast SEAObservationStepContext.exact

theorem with_exact_one_call (config : Configuration p) (step : Auxiliary p)
    (prefixWork : Nat) (proposal : Option (List Int)) :
    (withExact config step prefixWork proposal).exactCalls = 1 := by
  unfold withExact
  dsimp only
  split
  · rfl
  · split <;> rfl

theorem exact_calls_le_one (config : Configuration p) (step : Auxiliary p) (ordinary : Bool) :
    (compute config step ordinary).exactCalls ≤ 1 := by
  unfold compute
  dsimp only
  split
  · change (0 : Nat) ≤ 1
    omega
  · exact (with_exact_one_call _ _ _ _).le
  · split
    · exact (with_exact_one_call _ _ _ _).le
    · change (0 : Nat) ≤ 1
      omega

theorem fallback_reuses_exact (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (deferred : (fast config step ordinary).result = some none) :
    compute config step ordinary = withExact config step (fast config step ordinary).work none := by
  simp only [compute, deferred]

theorem verified_one_exact_call (config : Configuration p) (step : Auxiliary p) (ordinary : Bool)
    (checked : config.verifyObservations = true) :
    (compute config step ordinary).exactCalls = 1 := by
  have nonfail : (fast config step ordinary).result ≠ none := by
    unfold SEAObservationStepContext.fast
    rw [checked]
    exact SEAObservationFastProgram.verified_never_propagates _ _ _ _ _ _ _ _ _
  unfold compute
  dsimp only
  split
  · rename_i failed
    exact False.elim (nonfail failed)
  · exact with_exact_one_call _ _ _ _
  · simp only [checked, ite_true]
    exact with_exact_one_call _ _ _ _

end Cryptopals.SEAObservationStepProgram
