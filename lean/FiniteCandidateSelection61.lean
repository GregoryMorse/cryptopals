import FiniteProductFailures
import Mathlib.Data.Fintype.BigOperators

set_option autoImplicit false

namespace Cryptopals.FiniteCandidateSelection61

variable {A : Type} [Fintype A] [DecidableEq A]

/-- A finite stream contains no admitted candidate. The source is the full
    product space, with one independent uniform coordinate per draw. -/
def AllInvalid (admitted : Finset A) (trials : Nat) : Type :=
  {draws : Fin trials → A // ∀ index, draws index ∉ admitted}

noncomputable instance allInvalidFintype (admitted : Finset A)
    (trials : Nat) : Fintype (AllInvalid admitted trials) := by
  classical
  unfold AllInvalid
  infer_instance

private noncomputable def invalidStreamEquiv (admitted : Finset A)
    (trials : Nat) :
    AllInvalid admitted trials ≃
      (Fin trials → ↥((Finset.univ : Finset A) \ admitted)) where
  toFun stream index :=
    ⟨stream.1 index, Finset.mem_sdiff.mpr
      ⟨Finset.mem_univ _, stream.2 index⟩⟩
  invFun stream :=
    ⟨fun index => stream index,
      fun index => (Finset.mem_sdiff.mp (stream index).2).2⟩
  left_inv := by
    intro stream
    cases stream
    rfl
  right_inv := by
    intro stream
    funext index
    exact Subtype.ext rfl

/-- Exact exhaustion count, including every failed draw. No asymptotic or
    independence hypothesis is hidden: independence is the product source. -/
theorem all_invalid_card (admitted : Finset A) (trials : Nat) :
    Fintype.card (AllInvalid admitted trials) =
      (Fintype.card A - admitted.card) ^ trials := by
  classical
  calc
    _ = Fintype.card
        (Fin trials → ↥((Finset.univ : Finset A) \ admitted)) :=
      Fintype.card_congr (invalidStreamEquiv admitted trials)
    _ = ((Finset.univ : Finset A) \ admitted).card ^ trials := by
      rw [Fintype.card_fun, Fintype.card_coe, Fintype.card_fin]
    _ = (Fintype.card A - admitted.card) ^ trials := by
      rw [Finset.card_sdiff_of_subset (Finset.subset_univ admitted),
        Finset.card_univ]

/-- If at least half of the finite candidates are admitted, 128 uniform
    independent draws make complete exhaustion a 2^-128 event. This is a
    conditional density theorem, not an admission-density claim. -/
theorem half_density_128 (admitted : Finset A)
    (half : 2 * ((Fintype.card A) - admitted.card) ≤ Fintype.card A) :
    Fintype.card (AllInvalid admitted 128) * 2 ^ 128 ≤
      Fintype.card (Fin 128 → A) := by
  rw [all_invalid_card]
  have power := Nat.pow_le_pow_left half 128
  rw [Fintype.card_fun]
  calc
    _ = (2 * (Fintype.card A - admitted.card)) ^ 128 := by
      rw [mul_pow]
      ac_rfl
    _ ≤ (Fintype.card A) ^ 128 := power

/-- A finite arithmetic certificate for any stated candidate density and
    draw count transfers exactly to the full product source. -/
theorem arithmetic_certificate_128 (admitted : Finset A) (trials : Nat)
    (budget : (Fintype.card A - admitted.card) ^ trials * 2 ^ 128 ≤
      (Fintype.card A) ^ trials) :
    Fintype.card (AllInvalid admitted trials) * 2 ^ 128 ≤
      Fintype.card (Fin trials → A) := by
  simpa only [all_invalid_card, Fintype.card_fun, Fintype.card_fin] using budget

/-- An admission-free finite domain exhausts with certainty. Thus no
    uniform 2^-128 guarantee can cover such a nonempty product source. -/
theorem no_admitted_certain_exhaustion (trials : Nat)
    (nonempty : 0 < Fintype.card A) :
    Fintype.card (AllInvalid (∅ : Finset A) trials) =
        Fintype.card (Fin trials → A) ∧
      ¬ Fintype.card (AllInvalid (∅ : Finset A) trials) * 2 ^ 128 ≤
          Fintype.card (Fin trials → A) := by
  have equal : Fintype.card (AllInvalid (∅ : Finset A) trials) =
      Fintype.card (Fin trials → A) := by
    rw [all_invalid_card, Finset.card_empty, Nat.sub_zero, Fintype.card_fun,
      Fintype.card_fin]
  refine ⟨equal, ?_⟩
  rw [equal]
  have positive : 0 < Fintype.card (Fin trials → A) := by
    rw [Fintype.card_fun, Fintype.card_fin]
    exact Nat.pow_pos nonempty
  omega

end Cryptopals.FiniteCandidateSelection61
