import Fault66IdealOutcomeCount
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Enumerate random-oracle assignments on the actual finite set of curve
input pairs. When the designated fault pair is absent from the required-clear
set, a good assignment is exactly a nonzero 6-bit output for each distinct
clear pair and zero for the designated fault pair. The theorem is about
independent uniform values assigned to distinct inputs, not SHA-256. -/
namespace Cryptopals.Fault66ActualPairOutcomeCount

open Cryptopals.Fault66IdealOutcomeCount

variable {Pair : Type*} [DecidableEq Pair]

abbrev ClearInput (clear : Finset Pair) := {pair : Pair // pair ∈ clear}
abbrev PairInput (clear : Finset Pair) (target : Pair) :=
  {pair : Pair // pair ∈ insert target clear}

def GoodPairAssignment (clear : Finset Pair) (target : Pair) :=
  {outputs : PairInput clear target → Sample //
    outputs ⟨target, Finset.mem_insert_self _ _⟩ = 0 ∧
      ∀ pair : ClearInput clear,
        outputs ⟨pair.val, Finset.mem_insert_of_mem pair.property⟩ ≠ 0}

private def clearOfOther (clear : Finset Pair) (target : Pair)
    (pair : PairInput clear target) (different : pair.val ≠ target) :
    ClearInput clear := by
  refine ⟨pair.val, ?_⟩
  rcases Finset.mem_insert.mp pair.property with equal | member
  · exact False.elim (different equal)
  · exact member

def goodPairEquiv (clear : Finset Pair) (target : Pair)
    (separate : target ∉ clear) :
    GoodPairAssignment clear target ≃
      (ClearInput clear → NonzeroSample) where
  toFun assignment pair :=
    ⟨assignment.val ⟨pair.val, Finset.mem_insert_of_mem pair.property⟩,
      assignment.property.2 pair⟩
  invFun chosen :=
    ⟨fun pair => if different : pair.val ≠ target then
        (chosen (clearOfOther clear target pair different)).val else 0,
      by
        constructor
        · simp
        · intro pair
          have different : pair.val ≠ target := by
            intro equal
            exact separate (equal ▸ pair.property)
          simpa [different, clearOfOther] using (chosen pair).property⟩
  left_inv assignment := by
    apply Subtype.ext
    funext pair
    by_cases different : pair.val ≠ target
    · simp [different, clearOfOther]
    · have equal : pair.val = target := by simpa using different
      have atTarget := assignment.property.1
      have pairEq : pair = ⟨target, Finset.mem_insert_self _ _⟩ :=
        Subtype.ext equal
      subst pair
      simpa [different] using atTarget.symm
  right_inv chosen := by
    funext pair
    apply Subtype.ext
    have different : pair.val ≠ target := by
      intro equal
      exact separate (equal ▸ pair.property)
    simp [different, clearOfOther]

noncomputable instance goodPairFintype (clear : Finset Pair) (target : Pair) :
    Fintype (GoodPairAssignment clear target) := by
  classical
  change Fintype {outputs : PairInput clear target → Sample //
    outputs ⟨target, Finset.mem_insert_self _ _⟩ = 0 ∧
      ∀ pair : ClearInput clear,
        outputs ⟨pair.val, Finset.mem_insert_of_mem pair.property⟩ ≠ 0}
  infer_instance

noncomputable def actualIdealEquiv (clear : Finset Pair) (target : Pair)
    (separate : target ∉ clear) :
    GoodPairAssignment clear target ≃ GoodAssignment clear.card := by
  let ordered : ClearInput clear ≃ Fin clear.card :=
    Fintype.equivFinOfCardEq (Fintype.card_coe clear)
  let reindex :
      (ClearInput clear → NonzeroSample) ≃
        (Fin clear.card → NonzeroSample) :=
    { toFun := fun f index => f (ordered.symm index)
      invFun := fun f pair => f (ordered pair)
      left_inv := by intro f; funext pair; simp
      right_inv := by intro f; funext index; simp }
  exact (goodPairEquiv clear target separate).trans
    (reindex.trans (goodEquiv clear.card).symm)

theorem good_pair_assignment_count (clear : Finset Pair) (target : Pair)
    (separate : target ∉ clear) :
    Fintype.card (GoodPairAssignment clear target) = 63 ^ clear.card := by
  rw [Fintype.card_congr (actualIdealEquiv clear target separate)]
  exact good_assignment_count clear.card

theorem pair_input_count (clear : Finset Pair) (target : Pair)
    (separate : target ∉ clear) :
    Fintype.card (PairInput clear target) = clear.card + 1 := by
  rw [Fintype.card_coe (insert target clear)]
  exact Finset.card_insert_of_notMem separate

theorem total_pair_assignment_count (clear : Finset Pair) (target : Pair)
    (separate : target ∉ clear) :
    Fintype.card (PairInput clear target → Sample) =
      64 ^ (clear.card + 1) := by
  rw [Fintype.card_fun, pair_input_count clear target separate]
  simp [Sample]

theorem actual_pair_mass_is_ideal (clear : Finset Pair) (target : Pair)
    (separate : target ∉ clear) :
    Fintype.card (GoodPairAssignment clear target) =
      Cryptopals.Fault66IdealPerPointNumerics.idealSuccessMass clear.card ∧
    Fintype.card (PairInput clear target → Sample) =
      Cryptopals.Fault66IdealPerPointNumerics.idealTotalMass clear.card := by
  exact ⟨good_pair_assignment_count clear target separate,
    total_pair_assignment_count clear target separate⟩

end Cryptopals.Fault66ActualPairOutcomeCount
