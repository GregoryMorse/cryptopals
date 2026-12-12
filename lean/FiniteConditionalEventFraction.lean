import Mathlib.Data.Fintype.BigOperators
import Mathlib.Data.Fintype.Prod
import Mathlib.Data.Rat.Cast.Order
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false
set_option Elab.async false

/-! Equality of finite event fractions in every environment fiber survives
    adjoining the same uniform finite environment to both sources. -/
namespace Cryptopals.FiniteConditionalEventFraction

theorem product_fraction_eq
    {A B W : Type*} [Fintype A] [Fintype B] [Fintype W]
    [Nonempty A] [Nonempty B] [Nonempty W]
    (left : A → W → Prop) (right : B → W → Prop)
    [∀ source world, Decidable (left source world)]
    [∀ source world, Decidable (right source world)]
    (fiberFraction : ∀ world : W,
      (Fintype.card {source : A // left source world} : ℚ) /
          Fintype.card A =
        (Fintype.card {source : B // right source world} : ℚ) /
          Fintype.card B) :
    (Fintype.card {source : A × W // left source.1 source.2} : ℚ) /
        Fintype.card (A × W) =
      (Fintype.card {source : B × W // right source.1 source.2} : ℚ) /
        Fintype.card (B × W) := by
  classical
  let leftFiber : {source : A × W // left source.1 source.2} ≃
      Σ world : W, {source : A // left source world} := {
    toFun := fun source => ⟨source.1.2, ⟨source.1.1, source.2⟩⟩
    invFun := fun source => ⟨(source.2.1, source.1), source.2.2⟩
    left_inv := by intro source; cases source; rfl
    right_inv := by intro source; cases source with | mk world value => cases value; rfl
  }
  let rightFiber : {source : B × W // right source.1 source.2} ≃
      Σ world : W, {source : B // right source world} := {
    toFun := fun source => ⟨source.1.2, ⟨source.1.1, source.2⟩⟩
    invFun := fun source => ⟨(source.2.1, source.1), source.2.2⟩
    left_inv := by intro source; cases source; rfl
    right_inv := by intro source; cases source with | mk world value => cases value; rfl
  }
  have leftCount :
      Fintype.card {source : A × W // left source.1 source.2} =
        ∑ world : W, Fintype.card {source : A // left source world} := by
    calc
      _ = Fintype.card (Σ world : W,
          {source : A // left source world}) :=
        Fintype.card_congr leftFiber
      _ = _ := Fintype.card_sigma
  have rightCount :
      Fintype.card {source : B × W // right source.1 source.2} =
        ∑ world : W, Fintype.card {source : B // right source world} := by
    calc
      _ = Fintype.card (Σ world : W,
          {source : B // right source world}) :=
        Fintype.card_congr rightFiber
      _ = _ := Fintype.card_sigma
  have cardANonzero : (Fintype.card A : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt (Fintype.card_pos : 0 < Fintype.card A))
  have cardBNonzero : (Fintype.card B : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt (Fintype.card_pos : 0 < Fintype.card B))
  have fiberCross (world : W) :
      Fintype.card B * Fintype.card {source : A // left source world} =
        Fintype.card A * Fintype.card {source : B // right source world} := by
    have ratio := (div_eq_div_iff cardANonzero cardBNonzero).mp
      (fiberFraction world)
    have ratio' :
        (Fintype.card B : ℚ) *
            Fintype.card {source : A // left source world} =
          (Fintype.card A : ℚ) *
            Fintype.card {source : B // right source world} := by
      simpa only [mul_comm] using ratio
    exact_mod_cast ratio'
  have cross :
      Fintype.card B *
          Fintype.card {source : A × W // left source.1 source.2} =
        Fintype.card A *
          Fintype.card {source : B × W // right source.1 source.2} := by
    rw [leftCount, rightCount, Finset.mul_sum, Finset.mul_sum]
    exact Finset.sum_congr rfl (fun world _ => fiberCross world)
  have jointCross :
      Fintype.card (B × W) *
          Fintype.card {source : A × W // left source.1 source.2} =
        Fintype.card (A × W) *
          Fintype.card {source : B × W // right source.1 source.2} := by
    rw [Fintype.card_prod, Fintype.card_prod]
    calc
      (Fintype.card B * Fintype.card W) *
          Fintype.card {source : A × W // left source.1 source.2} =
        Fintype.card W *
          (Fintype.card B *
            Fintype.card {source : A × W // left source.1 source.2}) := by ac_rfl
      _ = Fintype.card W *
          (Fintype.card A *
            Fintype.card {source : B × W // right source.1 source.2}) := by rw [cross]
      _ = (Fintype.card A * Fintype.card W) *
          Fintype.card {source : B × W // right source.1 source.2} := by ac_rfl
  have leftNonzero : (Fintype.card (A × W) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt
      (Fintype.card_pos : 0 < Fintype.card (A × W)))
  have rightNonzero : (Fintype.card (B × W) : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt
      (Fintype.card_pos : 0 < Fintype.card (B × W)))
  apply (div_eq_div_iff leftNonzero rightNonzero).mpr
  have ratio' :
      (Fintype.card {source : A × W // left source.1 source.2} : ℚ) *
          Fintype.card (B × W) =
        (Fintype.card {source : B × W // right source.1 source.2} : ℚ) *
          Fintype.card (A × W) := by
    have jointCross' :
        (Fintype.card (B × W) : ℚ) *
            Fintype.card {source : A × W // left source.1 source.2} =
          (Fintype.card (A × W) : ℚ) *
            Fintype.card {source : B × W // right source.1 source.2} := by
      exact_mod_cast jointCross
    simpa only [mul_comm] using jointCross'
  exact ratio'

end Cryptopals.FiniteConditionalEventFraction
