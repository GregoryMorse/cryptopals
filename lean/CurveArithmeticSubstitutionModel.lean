import CurveArithmeticPowerModel

set_option autoImplicit false
set_option Elab.async false

/-! Substitute proved bit/dimension envelopes into primitive growth
bounds. This preserves constants and degrees when a generated operand is
itself polynomially bounded in original input parameters. -/
namespace Cryptopals.CurveArithmeticSubstitutionModel

open CurveArithmeticPowerModel

theorem one_le_power (size degree : Nat) : 1 ≤ (size+1)^degree := by
  simpa only [pow_zero] using power_degree_mono size 0 degree (Nat.zero_le _)

theorem rebase (cost radius size a b d e : Nat) (bounded : Bounded cost radius a d)
    (produced : Bounded radius size b e) : Bounded cost size (a*(b+1)^d) (e*d) := by
  have one := one_le_power size e
  have grown : radius+1 ≤ (b+1)*(size+1)^e := by
    unfold Bounded price at produced
    calc
      radius+1 ≤ b*(size+1)^e+(size+1)^e := Nat.add_le_add produced one
      _ = (b+1)*(size+1)^e := by rw [Nat.add_mul,Nat.one_mul]
  unfold Bounded price at *
  calc
    cost ≤ a*(radius+1)^d := bounded
    _ ≤ a*((b+1)*(size+1)^e)^d := Nat.mul_le_mul_left _ (Nat.pow_le_pow_left grown d)
    _ = (a*(b+1)^d)*(size+1)^(e*d) := by rw [mul_pow,←pow_mul]; ac_rfl

theorem maximum (left right size a b d e : Nat) (first : Bounded left size a d) (second : Bounded right size b e) :
    Bounded (max left right) size (max a b) (max d e) :=
  max_le (weaken left size a d _ _ first (Nat.le_max_left _ _) (Nat.le_max_left _ _))
    (weaken right size b e _ _ second (Nat.le_max_right _ _) (Nat.le_max_right _ _))

theorem composed_isBigO (cost radius : Nat → Nat) (a b d e : Nat)
    (bounded : ∀ size, Bounded (cost (radius size)) (radius size) a d)
    (produced : ∀ size, Bounded (radius size) size b e) :
    (fun size => (cost (radius size) : ℝ)) =O[Filter.atTop] (fun size => ((size+1 : Nat) : ℝ)^(e*d)) :=
  CurveArithmeticPowerModel.isBigO _ _ _ (fun size => rebase _ _ _ _ _ _ _ (bounded size) (produced size))

end Cryptopals.CurveArithmeticSubstitutionModel
