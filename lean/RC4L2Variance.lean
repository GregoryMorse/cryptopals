import RC4L2Math

/-! Pointwise variance inequalities for the reference score. -/
namespace Cryptopals.RC4L2Math

open RC4ScoreMoment

noncomputable section

def shapeCap (m M : ℝ) : ℝ := (m+3*M)/(4*(m+M))

theorem shape_factor_le_cap (a b m M : ℝ)
    (hm : 0 < m) (ha : m ≤ a) (hb : m ≤ b)
    (haM : a ≤ M) (hbM : b ≤ M) :
    (a+3*b)/(4*(a+b)) ≤ shapeCap m M := by
  have hM : 0 < M := lt_of_lt_of_le hm (ha.trans haM)
  have hab : 0 < a+b := by linarith
  have hmM : 0 < m+M := by linarith
  have cross : m*b ≤ M*a := by
    calc
      m*b ≤ m*M := mul_le_mul_of_nonneg_left hbM hm.le
      _ ≤ a*M := mul_le_mul_of_nonneg_right ha hM.le
      _ = M*a := by ring
  unfold shapeCap
  apply (div_le_div_iff₀ (by positivity : (0 : ℝ) < 4*(a+b))
    (by positivity : (0 : ℝ) < 4*(m+M))).mpr
  nlinarith [cross]

theorem abs_excess_le_cap (a b m M : ℝ)
    (hm : 0 < m) (ha : m ≤ a) (hb : m ≤ b)
    (haM : a ≤ M) (hbM : b ≤ M) :
    |excess a b/b| ≤ shapeCap m M * |a-b| / b := by
  have hab : 0 < a+b := by linarith
  have hbpos : 0 < b := lt_of_lt_of_le hm hb
  have hapos : 0 < a := lt_of_lt_of_le hm ha
  let c := shapeCap m M
  let factor := (a+3*b)/(4*(a+b))
  have factorPositive : 0 ≤ factor := by dsimp [factor]; positivity
  have factorBound : factor ≤ c := shape_factor_le_cap a b m M hm ha hb haM hbM
  have cPositive : 0 ≤ c := factorPositive.trans factorBound
  have result : |a-b| * factor/b ≤ c*|a-b| / b := by
    apply div_le_div_of_nonneg_right _ hbpos.le
    nlinarith [mul_le_mul_of_nonneg_left factorBound (abs_nonneg (a-b))]
  have identity : |excess a b/b| = |a-b| * factor/b := by
    dsimp [excess, factor]
    rw [abs_div, abs_div, abs_mul, abs_of_pos hbpos,
      abs_of_pos (by positivity : (0 : ℝ) < a+3*b),
      abs_of_pos (by positivity : (0 : ℝ) < 4*(a+b))]
    ring
  rw [identity]
  exact result

theorem weighted_excess_square_le_l2 (a b m M : ℝ)
    (hm : 0 < m) (ha : m ≤ a) (hb : m ≤ b)
    (haM : a ≤ M) (hbM : b ≤ M) :
    b*(excess a b/b)^2 ≤
      (shapeCap m M)^2*(a-b)^2/m := by
  have hbpos : 0 < b := lt_of_lt_of_le hm hb
  have hapos : 0 < a := lt_of_lt_of_le hm ha
  have hab : 0 < a+b := by linarith
  let c := shapeCap m M
  let factor := (a+3*b)/(4*(a+b))
  have factorPositive : 0 ≤ factor := by dsimp [factor]; positivity
  have factorBound : factor ≤ c := shape_factor_le_cap a b m M hm ha hb haM hbM
  have factorSquare : factor^2 ≤ c^2 :=
    (sq_le_sq₀ factorPositive (factorPositive.trans factorBound)).mpr factorBound
  have identity : b*(excess a b/b)^2 = (a-b)^2*factor^2/b := by
    dsimp [excess, factor]
    field_simp
  rw [identity]
  calc
    (a-b)^2*factor^2/b ≤ (a-b)^2*c^2/b :=
      div_le_div_of_nonneg_right
        (mul_le_mul_of_nonneg_left factorSquare (sq_nonneg _)) hbpos.le
    _ ≤ (a-b)^2*c^2/m := by
      apply (div_le_div_iff₀ hbpos hm).mpr
      exact mul_le_mul_of_nonneg_left hb (by positivity)
    _ = _ := by ring

theorem abs_excess_le_one (a b m M : ℝ)
    (hm : 0 < m) (ha : m ≤ a) (hb : m ≤ b)
    (haM : a ≤ M) (hbM : b ≤ M) (spread : M ≤ 2*m) :
    |excess a b/b| ≤ 1 := by
  have hM : 0 < M := lt_of_lt_of_le hm (ha.trans haM)
  have hmM : 0 < m+M := by linarith
  have capNonnegative : 0 ≤ shapeCap m M := by unfold shapeCap; positivity
  have capBound : shapeCap m M ≤ 1 := by
    unfold shapeCap
    apply (div_le_iff₀ (by positivity : (0 : ℝ) < 4*(m+M))).mpr
    linarith
  have difference : |a-b| ≤ M-m := abs_le.mpr ⟨by linarith, by linarith⟩
  have bounded : shapeCap m M*|a-b| ≤ b := by
    calc
      shapeCap m M*|a-b| ≤ 1*|a-b| :=
        mul_le_mul_of_nonneg_right capBound (abs_nonneg _)
      _ ≤ M-m := by simpa using difference
      _ ≤ m := by linarith
      _ ≤ b := hb
  exact (abs_excess_le_cap a b m M hm ha hb haM hbM).trans
    ((div_le_iff₀ (lt_of_lt_of_le hm hb)).mpr (by simpa using bounded))

theorem rounded_weighted_square_le_l2 (a b : Nat) (m M : ℝ)
    (hm : 0 < m) (ha : m ≤ a) (hb : m ≤ b)
    (haM : (a : ℝ) ≤ M) (hbM : (b : ℝ) ≤ M)
    (spread : M ≤ 2*m) :
    (b : ℝ)*((roundedWeight a b : ℝ)/(2 : ℝ)^64)^2 ≤
      (shapeCap m M)^2*((a : ℝ)-b)^2/m +
      (2/(2 : ℝ)^64 + 1/(2 : ℝ)^128)*(b : ℝ) := by
  have aPositive : 0 < a := by exact_mod_cast lt_of_lt_of_le hm ha
  have bPositive : 0 < b := by exact_mod_cast lt_of_lt_of_le hm hb
  have sq := rounded_weight_square_upper a b aPositive bPositive
  have sqWeighted := mul_le_mul_of_nonneg_left sq (by exact_mod_cast bPositive.le : (0 : ℝ) ≤ b)
  have base := weighted_excess_square_le_l2 (a : ℝ) (b : ℝ) m M
    hm ha hb haM hbM
  have unit := abs_excess_le_one (a : ℝ) (b : ℝ) m M
    hm ha hb haM hbM spread
  have cross := mul_le_mul_of_nonneg_left unit
    (by positivity : (0 : ℝ) ≤ (2/(2 : ℝ)^64)*(b : ℝ))
  nlinarith [sqWeighted, base, cross]

end
end Cryptopals.RC4L2Math
