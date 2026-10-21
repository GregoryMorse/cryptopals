import SEAElkiesOdeUniqueness
import SEAElkiesOdeHostSums

set_option autoImplicit false

/-! One manual Weierstrass coefficient update. The residual is evaluated
with the next cell still zero; the accepted odd denominator then forces the
unique cell that cancels it. -/
namespace Cryptopals.SEAElkiesOdeStep

open SEAElkiesEvenOde SEAElkiesOdeUniqueness SEAElkiesOdeHostSums

noncomputable def nextCell
    {F : Type*} [Field F] (W : PowerSeries F) (a b : F) (n : ℕ) : F :=
  odeResidual W a b n * (((2 * n + 1 : ℕ) : F)⁻¹)

noncomputable def appendCell
    {F : Type*} [Field F] (W : PowerSeries F) (q : F) (n : ℕ) :
    PowerSeries F :=
  W + PowerSeries.C q * PowerSeries.X ^ n

theorem append_cell_coeff
    {F : Type*} [Field F] (W : PowerSeries F) (q : F) (n i : ℕ) :
    PowerSeries.coeff i (appendCell W q n) =
      PowerSeries.coeff i W + if i = n then q else 0 := by
  simp only [appendCell, map_add, PowerSeries.coeff_C_mul_X_pow]

theorem append_cell_preserves_prefix
    {F : Type*} [Field F] (W : PowerSeries F) (q : F) (n : ℕ) :
    ∀ i < n, PowerSeries.coeff i (appendCell W q n) =
      PowerSeries.coeff i W := by
  intro i before
  rw [append_cell_coeff]
  simp [Nat.ne_of_lt before]

theorem append_cell_sets_next
    {F : Type*} [Field F] (W : PowerSeries F) (q : F) (n : ℕ)
    (zero : PowerSeries.coeff n W = 0) :
    PowerSeries.coeff n (appendCell W q n) = q := by
  rw [append_cell_coeff, zero]
  simp

theorem next_cell_cancels_residual
    {F : Type*} [Field F] (W : PowerSeries F) (a b : F) (n : ℕ)
    (positive : 0 < n)
    (denominator : ((2 * n + 1 : ℕ) : F) ≠ 0)
    (constant : PowerSeries.coeff 0 W = 1)
    (zero : PowerSeries.coeff n W = 0) :
    odeResidual (appendCell W (nextCell W a b n) n) a b n = 0 := by
  let q := nextCell W a b n
  let V := appendCell W q n
  have h0 : PowerSeries.coeff 0 V = 1 := by
    rw [append_cell_coeff]
    simp [constant, Ne.symm (Nat.ne_of_gt positive)]
  have hp : ∀ i < n, PowerSeries.coeff i V = PowerSeries.coeff i W :=
    append_cell_preserves_prefix W q n
  have hn : PowerSeries.coeff n V = q :=
    append_cell_sets_next W q n zero
  have hshift := ode_residual_shift V W a b n h0 constant hp
  rw [hn, zero, sub_zero] at hshift
  have hq : ((2 * n + 1 : ℕ) : F) * q = odeResidual W a b n := by
    dsimp [q, nextCell]
    field_simp
  linear_combination hshift - hq

theorem next_cell_satisfies_ode
    {F : Type*} [Field F] (W : PowerSeries F) (a b : F) (n : ℕ)
    (positive : 0 < n)
    (denominator : ((2 * n + 1 : ℕ) : F) ≠ 0)
    (constant : PowerSeries.coeff 0 W = 1)
    (zero : PowerSeries.coeff n W = 0) :
    let V := appendCell W (nextCell W a b n) n
    PowerSeries.coeff n ((evenOdeDerivative V) ^ 2) =
      PowerSeries.coeff n
        (V ^ 3 + PowerSeries.C a * PowerSeries.X ^ 2 * V +
          PowerSeries.C b * PowerSeries.X ^ 3) := by
  dsimp only
  exact sub_eq_zero.mp
    (next_cell_cancels_residual W a b n positive denominator constant zero)

theorem next_cell_is_host_recurrence
    {F : Type*} [Field F] (W : PowerSeries F) (a b : F) (n : ℕ)
    (positive : 2 ≤ n) (zero : PowerSeries.coeff n W = 0) :
    nextCell W a b n =
      ((∑ i ∈ Finset.range (n - 1),
          (((i + 1 : ℕ) : F) - 1) * PowerSeries.coeff (i + 1) W *
            (((n - (i + 1) : ℕ) : F) - 1) *
              PowerSeries.coeff (n - (i + 1)) W) -
        (∑ i ∈ Finset.range (n + 1),
          ∑ j ∈ Finset.range (n - i + 1),
            PowerSeries.coeff i W * PowerSeries.coeff j W *
              PowerSeries.coeff (n - i - j) W) -
        a * PowerSeries.coeff (n - 2) W -
        (if n = 3 then b else 0)) *
        (((2 * n + 1 : ℕ) : F)⁻¹) := by
  unfold nextCell
  rw [residual_as_host_sums, prior_differential_interior W n (by omega) zero]
  simp only [ite_eq_left positive, mul_ite, mul_one, mul_zero]
  split_ifs <;> ring

end Cryptopals.SEAElkiesOdeStep
