import Fault66SourcePairEnvelope
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Count the independent uniform 6-bit outcomes for a single candidate:
one designated fault output is zero, while `safe` distinct clear outputs are
nonzero. The count proves the ideal mass formula used by the adaptive
collision budget. Distinct curve-pair inputs and random-oracle semantics are
separate premises; deterministic SHA-256 is not modeled as random here. -/
namespace Cryptopals.Fault66IdealOutcomeCount

abbrev Sample := Fin 64
abbrev NonzeroSample := {sample : Sample // sample ≠ 0}

def GoodAssignment (safe : Nat) :=
  {outcomes : Fin (safe + 1) → Sample //
    outcomes 0 = 0 ∧ ∀ index : Fin safe, outcomes index.succ ≠ 0}

theorem nonzero_sample_count : Fintype.card NonzeroSample = 63 := by
  have split := Fintype.card_subtype_compl
    (fun sample : Sample => sample = 0)
  simp [NonzeroSample] at split ⊢

def goodEquiv (safe : Nat) :
    GoodAssignment safe ≃ (Fin safe → NonzeroSample) where
  toFun assignment index :=
    ⟨assignment.val index.succ, assignment.property.2 index⟩
  invFun chosen :=
    ⟨Fin.cons 0 (fun index => (chosen index).val), by
      constructor
      · simp
      · intro index
        simpa using (chosen index).property⟩
  left_inv assignment := by
    apply Subtype.ext
    funext index
    cases index using Fin.cases with
    | zero => simpa using assignment.property.1.symm
    | succ previous => simp
  right_inv chosen := by
    funext index
    apply Subtype.ext
    simp

noncomputable instance goodAssignmentFintype (safe : Nat) :
    Fintype (GoodAssignment safe) :=
  Fintype.ofEquiv (Fin safe → NonzeroSample) (goodEquiv safe).symm

theorem good_assignment_count (safe : Nat) :
    Fintype.card (GoodAssignment safe) = 63 ^ safe := by
  rw [Fintype.card_congr (goodEquiv safe)]
  simp

theorem total_assignment_count (safe : Nat) :
    Fintype.card (Fin (safe + 1) → Sample) = 64 ^ (safe + 1) := by
  simp [Sample]

theorem ideal_mass_is_exact_count (safe : Nat) :
    Fintype.card (GoodAssignment safe) =
      Cryptopals.Fault66IdealPerPointNumerics.idealSuccessMass safe ∧
    Fintype.card (Fin (safe + 1) → Sample) =
      Cryptopals.Fault66IdealPerPointNumerics.idealTotalMass safe := by
  exact ⟨good_assignment_count safe, total_assignment_count safe⟩

end Cryptopals.Fault66IdealOutcomeCount
