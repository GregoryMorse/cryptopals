import CurveArithmeticPowerModel

set_option autoImplicit false
set_option Elab.async false

/-! Convert uniform natural-number bounds to asymptotics in an original
input width, without identifying that width with the family index.
The unshifted version states its eventual positive-width threshold. -/
namespace Cryptopals.CurveArithmeticSizeAsymptotics

theorem shifted (cost width : Nat → Nat) (coefficient degree : Nat)
    (bounded : ∀ n, cost n ≤ coefficient*(width n+1)^degree) :
    (fun n => (cost n : ℝ)) =O[Filter.atTop]
      (fun n => ((width n+1 : Nat) : ℝ)^degree) := by
  apply Asymptotics.IsBigO.of_bound (coefficient : ℝ)
  apply Filter.Eventually.of_forall
  intro n
  have cast : (cost n : ℝ) ≤ (coefficient : ℝ)*((width n+1 : Nat) : ℝ)^degree := by
    exact_mod_cast bounded n
  simpa only [Real.norm_eq_abs,
    abs_of_nonneg (show (0 : ℝ) ≤ (cost n : ℝ) by positivity),
    abs_of_nonneg (show (0 : ℝ) ≤ ((width n+1 : Nat) : ℝ)^degree by positivity)] using cast

theorem unshifted (cost width : Nat → Nat) (coefficient degree : Nat)
    (bounded : ∀ n, cost n ≤ coefficient*(width n+1)^degree)
    (positive : ∀ᶠ n in Filter.atTop, 1 ≤ width n) :
    (fun n => (cost n : ℝ)) =O[Filter.atTop] (fun n => (width n : ℝ)^degree) := by
  apply Asymptotics.IsBigO.of_bound ((coefficient*2^degree : Nat) : ℝ)
  filter_upwards [positive] with n nonzero
  have bound := CurveArithmeticPowerModel.unshifted_bound (cost n) (width n) coefficient degree
    (bounded n) nonzero
  have cast : (cost n : ℝ) ≤ ((coefficient*2^degree : Nat) : ℝ)*(width n : ℝ)^degree := by
    exact_mod_cast bound
  simpa only [Real.norm_eq_abs,
    abs_of_nonneg (show (0 : ℝ) ≤ (cost n : ℝ) by positivity),
    abs_of_nonneg (show (0 : ℝ) ≤ (width n : ℝ)^degree by positivity)] using cast

end Cryptopals.CurveArithmeticSizeAsymptotics
