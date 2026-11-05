import SEAObservationCurveEntry
import SEAObservationCertificationWork
import SchoofCounterResidueWork

set_option autoImplicit false

/-! A fresh manual Schoof residue followed by the complete certifier, on
the original curve admitted by the actual arithmetic entry guard. The
residue is generated, not supplied. Work and retained retry-tree potential
are carried together. Repeated native validation and the surrounding
fast-attempt/controller schedule are separate composition steps. -/
namespace Cryptopals.SEAObservationExactCertificationWork

open SchoofGeneralFrobenius SchoofPrimeResidue

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
variable (accepted : (SEAObservationCurveEntry.compute csharp p a b).accepted = true)

noncomputable def fresh (step : Auxiliary p) : SchoofCounterResidueWork.Report :=
  let curve := SEAObservationCurveEntry.freshCurve csharp p a b accepted
  letI := SEAObservationCurveEntry.fresh_curve_isElliptic csharp p a b accepted
  SchoofCounterResidueWork.compute curve (.odd step)

noncomputable def freshBudget (step : Auxiliary p) : Nat :=
  let curve := SEAObservationCurveEntry.freshCurve csharp p a b accepted
  letI := SEAObservationCurveEntry.fresh_curve_isElliptic csharp p a b accepted
  SchoofCounterResidueWork.budget curve (.odd step)

attribute [local irreducible] SchoofCounterResidueWork.compute SchoofCounterResidueWork.budget

theorem fresh_exact (step : Auxiliary p) :
    (fresh csharp p a b accepted step).result =
      some ((actualTrace p a b % (step.ell : Int)).toNat) := by
  let _ := SEAObservationCurveEntry.fresh_curve_isElliptic csharp p a b accepted
  exact SchoofCounterResidueWork.exact_residue
    (SEAObservationCurveEntry.freshCurve csharp p a b accepted) (.odd step)

theorem fresh_complete_cost (step : Auxiliary p) :
    (fresh csharp p a b accepted step).work + (fresh csharp p a b accepted step).retained ≤
      freshBudget csharp p a b accepted step := by
  let _ := SEAObservationCurveEntry.fresh_curve_isElliptic csharp p a b accepted
  exact SchoofCounterResidueWork.complete_cost
    (SEAObservationCurveEntry.freshCurve csharp p a b accepted) (.odd step)

omit accepted csharp in
theorem native_residue (step : Auxiliary p) :
    (((actualTrace p a b % (step.ell : Int)).toNat : Nat) : Int) =
      actualTrace p a b % (step.ell : Int) := by
  apply Int.toNat_of_nonneg
  exact Int.emod_nonneg _ (by have := step.positive; change (2 * step.m + 1 : Int) ≠ 0; omega)

omit accepted csharp in
theorem residue_canonical (step : Auxiliary p) :
    0 ≤ actualTrace p a b % (step.ell : Int) ∧
      actualTrace p a b % (step.ell : Int) < (step.ell : Int) := by
  have positive : (0 : Int) < step.ell := by
    have := step.positive
    change (0 : Int) < 2 * step.m + 1
    omega
  exact ⟨Int.emod_nonneg _ (ne_of_gt positive), Int.emod_lt_of_pos _ positive⟩

structure Report where
  result : Option SEAControllerFallback.Observation
  work : Nat
  retained : Nat

noncomputable def compute (step : Auxiliary p) (candidates : List Int) : Report :=
  let manual := fresh csharp p a b accepted step
  match manual.result with
  | none => ⟨none, manual.work + 1, manual.retained⟩
  | some residue =>
      let checked := SEAObservationCertificationWork.compute csharp step.ell residue candidates
      ⟨some checked.observation, manual.work + checked.work + 2, manual.retained⟩

noncomputable def budget (step : Auxiliary p) (candidateBits count : Nat) : Nat :=
  freshBudget csharp p a b accepted step +
    SEAObservationCertificationWork.budget step.ell (max step.ell.size candidateBits) count + 2

theorem computed_result (step : Auxiliary p) (candidates : List Int) :
    (compute csharp p a b accepted step candidates).result =
      some (SEAObservationCertificationWork.compute csharp step.ell
        (actualTrace p a b % (step.ell : Int)) candidates).observation := by
  simp only [compute, fresh_exact, native_residue]

theorem actual_retained (step : Auxiliary p) (candidates : List Int) :
    ∃ observation,
      (compute csharp p a b accepted step candidates).result = some observation ∧
      observation.ell = (step.ell : Int) ∧
      actualTrace p a b % (step.ell : Int) ∈ observation.candidates ∧
      observation.candidates.Nodup ∧
      ∀ value ∈ observation.candidates, 0 ≤ value ∧ value < (step.ell : Int) := by
  have positive : 0 < step.ell := by have := step.positive; change 0 < 2 * step.m + 1; omega
  refine ⟨_, computed_result csharp p a b accepted step candidates,
    SEAObservationCertificationWork.modulus_preserved _ _ _ _, ?_,
    SEAObservationCertificationWork.nodup _ _ _ _, ?_⟩
  · exact SEAObservationCertificationWork.contains_actual csharp step.ell positive
      (actualTrace p a b) _ candidates rfl
  · exact SEAObservationCertificationWork.canonical csharp step.ell positive _ candidates
      (residue_canonical p a b step)

theorem complete_cost (step : Auxiliary p) (candidateBits : Nat) (candidates : List Int)
    (bounded : ∀ candidate ∈ candidates, candidate.natAbs.size ≤ candidateBits) :
    (compute csharp p a b accepted step candidates).work +
      (compute csharp p a b accepted step candidates).retained ≤
        budget csharp p a b accepted step candidateBits candidates.length := by
  have positive : 0 < step.ell := by have := step.positive; change 0 < 2 * step.m + 1; omega
  have paid := fresh_complete_cost csharp p a b accepted step
  have canonical := residue_canonical p a b step
  have bits := SchoofCrtStepWork.canonical_bits _ step.ell step.ell.size canonical (Nat.le_refl _)
  have checked := SEAObservationCertificationWork.complete_cost csharp step.ell
    (max step.ell.size candidateBits) positive (actualTrace p a b % (step.ell : Int)) candidates
    (bits.trans (Nat.le_max_left _ _))
    (fun candidate member => (bounded candidate member).trans (Nat.le_max_right _ _))
  simp only [compute, fresh_exact, native_residue]
  unfold budget
  omega

omit accepted csharp in
theorem host_result_agreement
    (pythonEntry : (SEAObservationCurveEntry.compute false p a b).accepted = true)
    (csharpEntry : (SEAObservationCurveEntry.compute true p a b).accepted = true)
    (step : Auxiliary p) (candidates : List Int) :
    (compute false p a b pythonEntry step candidates).result =
      (compute true p a b csharpEntry step candidates).result := by
  rw [computed_result, computed_result]
  congr 1
  apply SEAObservationCertificationWork.host_observation_agreement
  have := step.positive
  change 0 < 2 * step.m + 1
  omega

end Cryptopals.SEAObservationExactCertificationWork
