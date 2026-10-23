import SEAEtaLogDerivative59
import Mathlib.Algebra.MvPolynomial.PDeriv

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Actual chain rules for the bivariate eta relation and its weighted
partials. These justify the source-shaped dg_dot, dj_dot and E0_dot
expressions; regularity and nonvanishing guards are explicit. -/
namespace Cryptopals.SEAEtaPartialCalculus59

open Complex MvPolynomial SEAEtaLogDerivative59

noncomputable def value (P : MvPolynomial (Fin 2) ℂ) (x y : ℂ) : ℂ :=
  MvPolynomial.eval (fun i => if i = 0 then x else y) P

theorem partials_commute (P : MvPolynomial (Fin 2) ℂ) (i j : Fin 2) :
    pderiv i (pderiv j P) = pderiv j (pderiv i P) := by
  induction P using MvPolynomial.induction_on with
  | C a => simp
  | add P Q hp hq => simp [hp, hq]
  | mul_X P n hp =>
    simp only [pderiv_mul, map_add, pderiv_X, Pi.single_apply]
    split_ifs <;> simp_all

theorem value_hasDerivAt (P : MvPolynomial (Fin 2) ℂ)
    {f g : ℂ → ℂ} {df dg z : ℂ}
    (hf : HasDerivAt f df z) (hg : HasDerivAt g dg z) :
    HasDerivAt (fun w => value P (f w) (g w))
      (value (pderiv 0 P) (f z) (g z) * df +
        value (pderiv 1 P) (f z) (g z) * dg) z := by
  induction P using MvPolynomial.induction_on with
  | C a => simpa [value] using hasDerivAt_const z a
  | add P Q hp hq =>
    convert hp.fun_add hq using 1 <;> simp [value, add_mul]
    ring
  | mul_X P n hp =>
    fin_cases n
    · convert hp.fun_mul hf using 1 <;> simp [value, pderiv_X]
      ring
    · convert hp.fun_mul hg using 1 <;> simp [value, pderiv_X]
      ring

theorem value_q_derivative (P : MvPolynomial (Fin 2) ℂ)
    {f g : ℂ → ℂ} {z : ℂ}
    (hf : DifferentiableAt ℂ f z) (hg : DifferentiableAt ℂ g z) :
    qDeriv (fun w => value P (f w) (g w)) z =
      value (pderiv 0 P) (f z) (g z) * qDeriv f z +
        value (pderiv 1 P) (f z) (g z) * qDeriv g z := by
  unfold qDeriv
  rw [(value_hasDerivAt P hf.hasDerivAt hg.hasDerivAt).deriv]
  ring

theorem product_q_derivative {f g : ℂ → ℂ} {z : ℂ}
    (hf : DifferentiableAt ℂ f z) (hg : DifferentiableAt ℂ g z) :
    qDeriv (fun w => f w * g w) z =
      qDeriv f z * g z + f z * qDeriv g z := by
  unfold qDeriv
  rw [(hf.hasDerivAt.fun_mul hg.hasDerivAt).deriv]
  ring

noncomputable def weightedX (P : MvPolynomial (Fin 2) ℂ) (f g : ℂ → ℂ)
    (z : ℂ) : ℂ := f z * value (pderiv 0 P) (f z) (g z)

noncomputable def weightedY (P : MvPolynomial (Fin 2) ℂ) (f g : ℂ → ℂ)
    (z : ℂ) : ℂ := g z * value (pderiv 1 P) (f z) (g z)

theorem weighted_x_q_derivative (P : MvPolynomial (Fin 2) ℂ)
    {f g : ℂ → ℂ} {z : ℂ}
    (hf : DifferentiableAt ℂ f z) (hg : DifferentiableAt ℂ g z) :
    qDeriv (weightedX P f g) z =
      qDeriv f z * value (pderiv 0 P) (f z) (g z) +
        f z * (qDeriv f z * value (pderiv 0 (pderiv 0 P)) (f z) (g z) +
          qDeriv g z * value (pderiv 0 (pderiv 1 P)) (f z) (g z)) := by
  unfold weightedX
  rw [product_q_derivative hf (value_hasDerivAt (pderiv 0 P)
    hf.hasDerivAt hg.hasDerivAt).differentiableAt,
    value_q_derivative (pderiv 0 P) hf hg, partials_commute P 1 0]
  ring

theorem weighted_y_q_derivative (P : MvPolynomial (Fin 2) ℂ)
    {f g : ℂ → ℂ} {z : ℂ}
    (hf : DifferentiableAt ℂ f z) (hg : DifferentiableAt ℂ g z) :
    qDeriv (weightedY P f g) z =
      qDeriv g z * value (pderiv 1 P) (f z) (g z) +
        g z * (qDeriv g z * value (pderiv 1 (pderiv 1 P)) (f z) (g z) +
          qDeriv f z * value (pderiv 0 (pderiv 1 P)) (f z) (g z)) := by
  unfold weightedY
  rw [product_q_derivative hg (value_hasDerivAt (pderiv 1 P)
    hf.hasDerivAt hg.hasDerivAt).differentiableAt,
    value_q_derivative (pderiv 1 P) hf hg]
  ring

noncomputable def sourceE0 (P : MvPolynomial (Fin 2) ℂ)
    (s : ℂ) (f g : ℂ → ℂ) (z : ℂ) : ℂ :=
  -s * weightedX P f g z / (12 * weightedY P f g z)

theorem source_e0_q_derivative (P : MvPolynomial (Fin 2) ℂ) (s : ℂ)
    {f g : ℂ → ℂ} {z : ℂ}
    (hf : DifferentiableAt ℂ f z) (hg : DifferentiableAt ℂ g z)
    (guard : weightedY P f g z ≠ 0) :
    qDeriv (sourceE0 P s f g) z =
      (-s * qDeriv (weightedX P f g) z / 12 -
        sourceE0 P s f g z * qDeriv (weightedY P f g) z) /
          weightedY P f g z := by
  have dx : DifferentiableAt ℂ (weightedX P f g) z :=
    hf.mul (value_hasDerivAt (pderiv 0 P) hf.hasDerivAt hg.hasDerivAt).differentiableAt
  have dy : DifferentiableAt ℂ (weightedY P f g) z :=
    hg.mul (value_hasDerivAt (pderiv 1 P) hf.hasDerivAt hg.hasDerivAt).differentiableAt
  unfold sourceE0 qDeriv
  rw [((dx.hasDerivAt.const_mul (-s)).fun_div
    (dy.hasDerivAt.const_mul 12) (mul_ne_zero (by norm_num) guard)).deriv]
  field_simp [guard]

end Cryptopals.SEAEtaPartialCalculus59
