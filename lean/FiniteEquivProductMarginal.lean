import FiniteFiberEventAggregation
import Mathlib.Data.Fintype.Prod

set_option autoImplicit false
set_option Elab.async false

/-! A finite source equivalence with an unused residual coordinate preserves
    the exact event fraction of every observation of the other coordinate. -/
namespace Cryptopals.FiniteEquivProductMarginal

theorem event_fraction_eq {A B C D : Type*}
    [Fintype A] [Fintype B] [Fintype C]
    [Nonempty A] [Nonempty B] [Nonempty C]
    (split : A ≃ B × C) (left : A → D) (right : B → D)
    (same : ∀ source, left source = right (split source).1)
    (bad : D → Prop) [DecidablePred bad] :
    (Fintype.card {source : A // bad (left source)} : ℚ) /
        Fintype.card A =
      (Fintype.card {source : B // bad (right source)} : ℚ) /
        Fintype.card B := by
  classical
  let fiber : {source : A // bad (left source)} ≃
      ({source : B // bad (right source)} × C) := {
    toFun := fun source =>
      (⟨(split source.val).1, by
        rw [← same source.val]
        exact source.property⟩, (split source.val).2)
    invFun := fun pair =>
      ⟨split.symm (pair.1.val, pair.2), by
        rw [same, split.apply_symm_apply]
        exact pair.1.property⟩
    left_inv := by
      intro source
      apply Subtype.ext
      exact split.symm_apply_apply source.val
    right_inv := by
      intro pair
      apply Prod.ext
      · apply Subtype.ext
        change (split (split.symm (pair.1.val, pair.2))).1 = pair.1.val
        exact congrArg Prod.fst
          (split.apply_symm_apply (pair.1.val, pair.2))
      · change (split (split.symm (pair.1.val, pair.2))).2 = pair.2
        exact congrArg Prod.snd
          (split.apply_symm_apply (pair.1.val, pair.2))
  }
  have selected : Fintype.card {source : A // bad (left source)} =
      Fintype.card {source : B // bad (right source)} *
        Fintype.card C := by
    calc
      Fintype.card {source : A // bad (left source)} =
          Fintype.card ({source : B // bad (right source)} × C) :=
        Fintype.card_congr fiber
      _ = _ := Fintype.card_prod _ _
  have total : Fintype.card A = Fintype.card B * Fintype.card C := by
    calc
      Fintype.card A = Fintype.card (B × C) :=
        Fintype.card_congr split
      _ = _ := Fintype.card_prod _ _
  have leftNonzero : (Fintype.card A : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt (Fintype.card_pos : 0 < Fintype.card A))
  have rightNonzero : (Fintype.card B : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt (Fintype.card_pos : 0 < Fintype.card B))
  apply (div_eq_div_iff leftNonzero rightNonzero).mpr
  exact_mod_cast (by rw [selected, total]; ac_rfl)

end Cryptopals.FiniteEquivProductMarginal
