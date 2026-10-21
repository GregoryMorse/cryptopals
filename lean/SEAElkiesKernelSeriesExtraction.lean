import SEAEtaFiniteNewtonLoop
import Mathlib.RingTheory.PowerSeries.Derivative
import Mathlib.Tactic

set_option autoImplicit false

/-! The finite algebraic kernel-series extraction in both Elkies hosts.
`expStream` is the source's logarithmic-derivative recurrence, and the
descending triangular solve turns its first `d+1` cells into the
low-first kernel coefficients. The analytic/Vélu identity supplying the
correct logarithmic series remains a separate geometric theorem. -/
namespace Cryptopals.SEAElkiesKernelSeriesExtraction

open SEAEtaJExtraction SEAEtaJTriangular

variable {F : Type*} [Field F]

def wpUnit (coeff : ℕ → F) : ℕ → F
  | 0 => 1
  | 1 => 0
  | n + 2 => coeff (n + 1)

theorem wp_unit_constant (coeff : ℕ → F) : wpUnit coeff 0 = 1 := rfl

/-- A degree-`d` polynomial with descending coefficients, evaluated at a
Laurent coordinate `X=t⁻¹ U(t)` and multiplied by `t^d`, becomes an honest
power series. Terms beyond degree `d` never enter the host extraction. -/
noncomputable def normalizedKernelSeries
    (unit coefficients : ℕ → F) (d : ℕ) : PowerSeries F :=
  ∑ k ∈ Finset.range (d + 1),
    PowerSeries.C (coefficients k) * PowerSeries.X ^ k *
      (SEAEtaFormalLaurent.formalPower unit) ^ (d - k)

/-- Pole clearing over a ring when the local parameter has an explicit
inverse, including the formal Laurent-series ring. -/
theorem normalized_polynomial_substitution_unit
    {R : Type*} [CommRing R]
    (coefficients : ℕ → R) (d : ℕ) (t inverse unit : R)
    (cancellation : t * inverse = 1) :
    t ^ d *
        (∑ k ∈ Finset.range (d + 1),
          coefficients k * (inverse * unit) ^ (d - k)) =
      ∑ k ∈ Finset.range (d + 1),
        coefficients k * t ^ k * unit ^ (d - k) := by
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro k hk
  have within : k ≤ d := Nat.lt_succ_iff.mp (Finset.mem_range.mp hk)
  have split : d - k + k = d := Nat.sub_add_cancel within
  have hpow : t ^ d = t ^ (d - k) * t ^ k := by
    rw [← pow_add, split]
  rw [hpow, mul_pow]
  have hcancel : t ^ (d - k) * inverse ^ (d - k) = 1 := by
    rw [← mul_pow, cancellation, one_pow]
  calc
    t ^ (d - k) * t ^ k * (coefficients k *
        (inverse ^ (d - k) * unit ^ (d - k))) =
      coefficients k * t ^ k *
        (t ^ (d - k) * inverse ^ (d - k)) * unit ^ (d - k) := by ring
    _ = _ := by rw [hcancel]; ring

/-- Clearing a Laurent coordinate's pole changes a descending degree-`d`
polynomial into the finite normalized power sum. This algebraic identity is
independent of any elliptic-curve or eta interpretation. -/
theorem normalized_polynomial_substitution
    (coefficients : ℕ → F) (d : ℕ) (t unit : F) (nonzero : t ≠ 0) :
    t ^ d *
        (∑ k ∈ Finset.range (d + 1),
          coefficients k * (unit / t) ^ (d - k)) =
      ∑ k ∈ Finset.range (d + 1),
        coefficients k * t ^ k * unit ^ (d - k) := by
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro k hk
  have within : k ≤ d := Nat.lt_succ_iff.mp (Finset.mem_range.mp hk)
  have split : d - k + k = d := Nat.sub_add_cancel within
  have hpow : t ^ d = t ^ (d - k) * t ^ k := by
    rw [← pow_add, split]
  rw [div_pow, hpow]
  field_simp [nonzero]

/-- The generic pole-clearing equation instantiated in Mathlib's Laurent
series ring, with `t` the formal parameter and `t⁻¹` its explicit inverse. -/
theorem normalized_kernel_laurent_substitution
    (unit coefficients : ℕ → F) (d : ℕ) :
    let U : LaurentSeries F := SEAEtaFormalLaurent.formalPower unit
    let t : LaurentSeries F := HahnSeries.single 1 1
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    t ^ d *
        (∑ k ∈ Finset.range (d + 1),
          ((PowerSeries.C (coefficients k) : PowerSeries F) : LaurentSeries F) *
            (inverse * U) ^ (d - k)) =
      (normalizedKernelSeries unit coefficients d : LaurentSeries F) := by
  dsimp only
  have cancellation :
      (HahnSeries.single (1 : ℤ) (1 : F) : LaurentSeries F) *
        HahnSeries.single (-1) 1 = 1 := by
    rw [HahnSeries.single_mul_single]
    norm_num
  have h := normalized_polynomial_substitution_unit
    (R := LaurentSeries F)
    (fun k => ((PowerSeries.C (coefficients k) : PowerSeries F) : LaurentSeries F))
    d (HahnSeries.single 1 1) (HahnSeries.single (-1) 1)
    (SEAEtaFormalLaurent.formalPower unit : LaurentSeries F) cancellation
  rw [h]
  simp only [normalizedKernelSeries, map_sum, map_mul, map_pow,
    PowerSeries.coe_X]

/-- The normalized host series is exactly the genuine polynomial evaluated
at the formal Laurent coordinate `t⁻¹ U(t)`, with its pole cleared. -/
theorem normalized_kernel_laurent_polynomial
    (p : Polynomial F) (d : ℕ) (degree : p.natDegree ≤ d)
    (unit : ℕ → F) :
    let U : LaurentSeries F := SEAEtaFormalLaurent.formalPower unit
    let t : LaurentSeries F := HahnSeries.single 1 1
    let inverse : LaurentSeries F := HahnSeries.single (-1) 1
    t ^ d * Polynomial.aeval (inverse * U) p =
      (normalizedKernelSeries unit (fun k => p.coeff (d - k)) d :
        LaurentSeries F) := by
  dsimp only
  let L : LaurentSeries F :=
    HahnSeries.single (-1) 1 *
      (SEAEtaFormalLaurent.formalPower unit : LaurentSeries F)
  have hsum : Polynomial.aeval L p =
      ∑ k ∈ Finset.range (d + 1),
        ((PowerSeries.C (p.coeff (d - k)) : PowerSeries F) : LaurentSeries F) *
          L ^ (d - k) := by
    conv_lhs => rw [p.as_sum_range_C_mul_X_pow'
      (Nat.lt_succ_of_le degree)]
    simp only [map_sum, map_mul, Polynomial.aeval_C,
      Polynomial.aeval_X, map_pow]
    rw [← Finset.sum_range_reflect
      (fun i => algebraMap F (LaurentSeries F) (p.coeff i) * L ^ i)
      (d + 1)]
    apply Finset.sum_congr rfl
    intro k hk
    have inside : k ≤ d := Nat.lt_succ_iff.mp (Finset.mem_range.mp hk)
    have cancel : d + 1 - 1 - k = d - k := by omega
    simp only [cancel, PowerSeries.coe_C,
      LaurentSeries.algebraMap_apply]
  rw [show HahnSeries.single (-1 : ℤ) (1 : F) *
      (SEAEtaFormalLaurent.formalPower unit : LaurentSeries F) = L from rfl,
    hsum]
  exact normalized_kernel_laurent_substitution unit
    (fun k => p.coeff (d - k)) d

/-- The source's cell convolution is exactly the coefficient of that
normalized power series through its pole degree. -/
theorem normalized_kernel_series_coefficient
    (unit coefficients : ℕ → F) (d n : ℕ) (within : n ≤ d) :
    PowerSeries.coeff n (normalizedKernelSeries unit coefficients d) =
      normalizedPolynomialCell unit coefficients d n := by
  classical
  unfold normalizedKernelSeries normalizedPolynomialCell
  simp only [map_sum]
  have subset : Finset.range (n + 1) ⊆ Finset.range (d + 1) :=
    Finset.range_mono (by omega)
  rw [← Finset.sum_subset subset]
  · apply Finset.sum_congr rfl
    intro k hk
    have hkn : k ≤ n := Nat.lt_succ_iff.mp (Finset.mem_range.mp hk)
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul', ite_eq_left hkn]
    rw [SEAEtaPowerStreams.power_stream_coefficient]
  · intro k hkd hkn
    have beyond : n < k := by
      have : ¬ k < n + 1 := fun h => hkn (Finset.mem_range.mpr h)
      omega
    rw [mul_assoc, PowerSeries.coeff_C_mul,
      PowerSeries.coeff_X_pow_mul', ite_eq_right (not_le.mpr beyond)]
    simp

/-- The finite extraction criterion's left side is the corresponding
coefficient of the genuine formal derivative. -/
theorem normalized_kernel_series_derivative_coefficient
    (unit coefficients : ℕ → F) (d n : ℕ)
    (positive : 0 < n) (within : n ≤ d) :
    PowerSeries.coeff (n - 1)
      (PowerSeries.derivative (normalizedKernelSeries unit coefficients d)) =
      (n : F) * normalizedPolynomialCell unit coefficients d n := by
  rw [PowerSeries.coeff_derivative]
  have hs : n - 1 + 1 = n := by omega
  rw [hs, normalized_kernel_series_coefficient unit coefficients d n within]
  have hcast : ((n - 1 : ℕ) : F) + 1 = (n : F) := by
    simpa only [Nat.cast_add, Nat.cast_one] using
      congrArg (fun m : ℕ => (m : F)) hs
  rw [← hcast]
  ring

/-- The right side of the source recurrence is the coefficient of the
logarithmic-series derivative multiplied by the normalized kernel series. -/
theorem normalized_kernel_log_product_coefficient
    (unit coefficients logarithm : ℕ → F) (d n : ℕ)
    (positive : 0 < n) (within : n ≤ d) :
    PowerSeries.coeff (n - 1)
      (PowerSeries.derivative (SEAEtaFormalLaurent.formalPower logarithm) *
        normalizedKernelSeries unit coefficients d) =
      ∑ k ∈ Finset.range n,
        ((k + 1 : ℕ) : F) * logarithm (k + 1) *
          normalizedPolynomialCell unit coefficients d (n - 1 - k) := by
  let H := normalizedKernelSeries unit coefficients d
  let L := SEAEtaFormalLaurent.formalPower logarithm
  have hder : PowerSeries.derivative L =
      SEAEtaFormalLaurent.formalPower
        (fun k => ((k + 1 : ℕ) : F) * logarithm (k + 1)) := by
    ext k
    simp [L, SEAEtaFormalLaurent.formalPower,
      PowerSeries.coeff_derivative, mul_comm]
  have hmk : H = SEAEtaFormalLaurent.formalPower
      (fun k => PowerSeries.coeff k H) := by
    ext k
    simp [SEAEtaFormalLaurent.formalPower]
  change PowerSeries.coeff (n - 1) (PowerSeries.derivative L * H) = _
  rw [hder, hmk, SEAEtaFormalLaurent.power_product_coefficient]
  unfold SEAEtaPhase.convolutionCoefficient
  have hs : n - 1 + 1 = n := by omega
  rw [hs]
  apply Finset.sum_congr rfl
  intro k hk
  have hindex : n - 1 - k ≤ d := by omega
  change _ * PowerSeries.coeff (n - 1 - k) H = _
  rw [show H = normalizedKernelSeries unit coefficients d from rfl,
    normalized_kernel_series_coefficient unit coefficients d
      (n - 1 - k) hindex]

/-- A geometric formal logarithmic-derivative identity implies precisely
the finite cell equation consumed by both Elkies implementations. -/
theorem formal_log_derivative_implies_host_cells
    (unit coefficients logarithm : ℕ → F) (d : ℕ)
    (identity :
      PowerSeries.derivative (normalizedKernelSeries unit coefficients d) =
        PowerSeries.derivative
          (SEAEtaFormalLaurent.formalPower logarithm) *
            normalizedKernelSeries unit coefficients d)
    (n : ℕ) (positive : 0 < n) (within : n ≤ d) :
    (n : F) * normalizedPolynomialCell unit coefficients d n =
      ∑ k ∈ Finset.range n,
        ((k + 1 : ℕ) : F) * logarithm (k + 1) *
          normalizedPolynomialCell unit coefficients d (n - 1 - k) := by
  have h := congrArg (PowerSeries.coeff (n - 1)) identity
  rw [normalized_kernel_series_derivative_coefficient unit coefficients d n
      positive within,
    normalized_kernel_log_product_coefficient unit coefficients logarithm
      d n positive within] at h
  exact h

/-- The two hosts compute the same Laurent coefficients from the short
Weierstrass parameters. The recurrence is the literal `h=1..k-2` loop;
the first three cells are the host's zero, `-a/5`, and `-b/7`. -/
theorem wp_coefficients_unique_prefix (a b : F)
    (left right : ℕ → F) (d : ℕ)
    (leftZero : left 0 = 0) (rightZero : right 0 = 0)
    (leftOne : left 1 = -a / 5) (rightOne : right 1 = -a / 5)
    (leftTwo : left 2 = -b / 7) (rightTwo : right 2 = -b / 7)
    (leftStep : ∀ k, 3 ≤ k → k ≤ d →
      left k =
        (3 * ∑ h ∈ Finset.Ico 1 (k - 1), left h * left (k - 1 - h)) /
          (((k - 2) * (2 * k + 3) : ℕ) : F))
    (rightStep : ∀ k, 3 ≤ k → k ≤ d →
      right k =
        (3 * ∑ h ∈ Finset.Ico 1 (k - 1), right h * right (k - 1 - h)) /
          (((k - 2) * (2 * k + 3) : ℕ) : F)) :
    ∀ k ≤ d, left k = right k := by
  intro k
  induction k using Nat.strong_induction_on with
  | h k ih =>
      intro bound
      by_cases atZero : k = 0
      · subst k
        exact leftZero.trans rightZero.symm
      by_cases atOne : k = 1
      · subst k
        exact leftOne.trans rightOne.symm
      by_cases atTwo : k = 2
      · subst k
        exact leftTwo.trans rightTwo.symm
      have high : 3 ≤ k := by omega
      rw [leftStep k high bound, rightStep k high bound]
      congr 1
      congr 1
      apply Finset.sum_congr rfl
      intro h membership
      obtain ⟨lower, upper⟩ := Finset.mem_Ico.mp membership
      rw [ih h (by omega) (by omega),
        ih (k - 1 - h) (by omega) (by omega)]

/-- An accepted source-style division also satisfies the multiplication
form of the Laurent recurrence. The host rejects noninvertible divisors. -/
theorem wp_step_mul_denominator (coeff : ℕ → F) (k : ℕ)
    (nonzero : (((k - 2) * (2 * k + 3) : ℕ) : F) ≠ 0)
    (step : coeff k =
      (3 * ∑ h ∈ Finset.Ico 1 (k - 1), coeff h * coeff (k - 1 - h)) /
        (((k - 2) * (2 * k + 3) : ℕ) : F)) :
    coeff k * (((k - 2) * (2 * k + 3) : ℕ) : F) =
      3 * ∑ h ∈ Finset.Ico 1 (k - 1), coeff h * coeff (k - 1 - h) := by
  exact (eq_div_iff nonzero).mp step

noncomputable def expStream (logarithm : ℕ → F) : ℕ → F
  | 0 => 1
  | n + 1 =>
      (∑ j : Fin (n + 1),
        ((n + 1 - j : ℕ) : F) * logarithm (n + 1 - j) *
          expStream logarithm j) / ((n + 1 : ℕ) : F)
termination_by n => n
decreasing_by exact j.isLt

theorem exp_stream_constant (logarithm : ℕ → F) :
    expStream logarithm 0 = 1 := by simp [expStream]

theorem exp_stream_source_recurrence (logarithm : ℕ → F) (n : ℕ) :
    expStream logarithm (n + 1) =
      (∑ k ∈ Finset.range (n + 1),
        ((k + 1 : ℕ) : F) * logarithm (k + 1) *
          expStream logarithm (n - k)) / ((n + 1 : ℕ) : F) := by
  rw [expStream]
  congr 1
  rw [Fin.sum_univ_eq_sum_range
    (fun j : ℕ => ((n + 1 - j : ℕ) : F) *
      logarithm (n + 1 - j) * expStream logarithm j) (n + 1)]
  rw [← Finset.sum_range_reflect
    (fun j : ℕ => ((n + 1 - j : ℕ) : F) *
      logarithm (n + 1 - j) * expStream logarithm j) (n + 1)]
  apply Finset.sum_congr rfl
  intro k membership
  have inside : k < n + 1 := Finset.mem_range.mp membership
  have first : n + 1 - 1 - k = n - k := by omega
  have second : n + 1 - (n - k) = k + 1 := by omega
  rw [first, second]

/-- Through degree `d<p`, the source's divisions by `1..d` are units in
the prime field, so the exponential loop satisfies its logarithmic
derivative identity without a hidden zero-denominator case. -/
theorem exp_stream_prime_field_log_derivative
    (p d : ℕ) [Fact (Nat.Prime p)] (small : d < p)
    (logarithm : ℕ → ZMod p) (n : ℕ)
    (positive : 0 < n) (within : n ≤ d) :
    ((n : ℕ) : ZMod p) * expStream logarithm n =
      ∑ k ∈ Finset.range n,
        ((k + 1 : ℕ) : ZMod p) * logarithm (k + 1) *
          expStream logarithm (n - 1 - k) := by
  cases n with
  | zero => omega
  | succ m =>
      have nonzero : ((m + 1 : ℕ) : ZMod p) ≠ 0 :=
        SEAEtaNewton.prime_field_denominators p d small
          (m + 1) (by omega) within
      have h := (eq_div_iff nonzero).mp
        (exp_stream_source_recurrence logarithm m)
      have cancel : m + 1 - 1 = m := by omega
      simpa only [Nat.succ_eq_add_one, cancel, mul_comm] using h

/-- The host asks for inverses of every `n=1..d`. Successful completion
therefore forces `d<p`; otherwise the request at `n=p` would invert zero. -/
theorem accepted_exp_divisors_force_degree_below_characteristic
    (p d : ℕ) [Fact (Nat.Prime p)]
    (accepted : ∀ n, 0 < n → n ≤ d → ((n : ℕ) : ZMod p) ≠ 0) :
    d < p := by
  by_contra notSmall
  have prime : Nat.Prime p := Fact.out
  have impossible := accepted p prime.pos (by omega)
  exact impossible (by simp)

theorem exp_stream_unique_prefix (logarithm host : ℕ → F) (d : ℕ)
    (base : host 0 = 1)
    (step : ∀ n < d,
      host (n + 1) =
        (∑ k ∈ Finset.range (n + 1),
          ((k + 1 : ℕ) : F) * logarithm (k + 1) *
            host (n - k)) / ((n + 1 : ℕ) : F)) :
    ∀ n ≤ d, host n = expStream logarithm n := by
  intro n
  induction n using Nat.strong_induction_on with
  | h n ih =>
      intro bound
      cases n with
      | zero => simpa [exp_stream_constant] using base
      | succ m =>
          rw [step m (by omega), exp_stream_source_recurrence]
          congr 1
          apply Finset.sum_congr rfl
          intro k membership
          have kBound : k ≤ m := Nat.lt_succ_iff.mp
            (Finset.mem_range.mp membership)
          rw [ih (m - k) (by omega) (by omega)]

theorem host_extraction_eq_canonical
    (coeff logarithm host : ℕ → F) (d : ℕ)
    (base : host 0 = 1)
    (step : ∀ n < d,
      host (n + 1) =
        (∑ k ∈ Finset.range (n + 1),
          ((k + 1 : ℕ) : F) * logarithm (k + 1) *
            host (n - k)) / ((n + 1 : ℕ) : F)) :
    extractedPrefix (wpUnit coeff) host d (d + 1) =
      extractedPrefix (wpUnit coeff) (expStream logarithm) d (d + 1) := by
  exact SEAEtaFiniteNewtonLoop.extracted_prefix_eq_of_target_prefix
    (wpUnit coeff) host (expStream logarithm) d (d + 1)
    (by intro n inside
        exact exp_stream_unique_prefix logarithm host d base step n
          (Nat.lt_succ_iff.mp inside))

/-- The host's inner residual-subtraction loop, retaining the old cells
below the current shift and subtracting a shifted power from every cell at
or above it. -/
noncomputable def sourceResidual (unit target : ℕ → F) (d : ℕ) : ℕ → ℕ → F
  | 0 => target
  | n + 1 => fun cell =>
      if n ≤ cell then
        sourceResidual unit target d n cell -
          sourceResidual unit target d n n *
            SEAEtaPowerStreams.powerStream unit (d - n) (cell - n)
      else sourceResidual unit target d n cell

theorem normalized_cell_update (unit coefficients : ℕ → F) (d n cell : ℕ)
    (inside : n ≤ cell) (zero : coefficients n = 0) (value : F) :
    normalizedPolynomialCell unit (Function.update coefficients n value) d cell =
      normalizedPolynomialCell unit coefficients d cell +
        value * SEAEtaPowerStreams.powerStream unit (d - n) (cell - n) := by
  unfold normalizedPolynomialCell
  have pointwise : ∀ k ∈ Finset.range (cell + 1),
      Function.update coefficients n value k *
          SEAEtaPowerStreams.powerStream unit (d - k) (cell - k) =
        coefficients k * SEAEtaPowerStreams.powerStream unit (d - k) (cell - k) +
          if k = n then
            value * SEAEtaPowerStreams.powerStream unit (d - n) (cell - n)
          else 0 := by
    intro k _
    by_cases atIndex : k = n
    · subst k
      simp [Function.update_self, zero]
    · simp [atIndex]
  calc
    (∑ k ∈ Finset.range (cell + 1),
        Function.update coefficients n value k *
          SEAEtaPowerStreams.powerStream unit (d - k) (cell - k)) =
      ∑ k ∈ Finset.range (cell + 1),
        (coefficients k * SEAEtaPowerStreams.powerStream unit (d - k) (cell - k) +
          if k = n then
            value * SEAEtaPowerStreams.powerStream unit (d - n) (cell - n)
          else 0) := by apply Finset.sum_congr rfl; exact pointwise
    _ = (∑ k ∈ Finset.range (cell + 1),
          coefficients k * SEAEtaPowerStreams.powerStream unit (d - k) (cell - k)) +
        value * SEAEtaPowerStreams.powerStream unit (d - n) (cell - n) := by
      rw [Finset.sum_add_distrib]
      simp [Finset.sum_ite_eq', Finset.mem_range, inside]

/-- The literal residual after `steps` iterations equals the target minus
the polynomial assembled by the abstract triangular update. -/
theorem source_residual_invariant (unit target : ℕ → F) (d steps : ℕ) :
    ∀ cell, steps ≤ cell →
      sourceResidual unit target d steps cell =
        target cell -
          normalizedPolynomialCell unit
            (extractedPrefix unit target d steps) d cell := by
  induction steps with
  | zero =>
      intro cell _
      simp [sourceResidual, extractedPrefix, normalizedPolynomialCell]
  | succ steps ih =>
      intro cell inside
      have previous := ih cell (by omega)
      have pivot := ih steps le_rfl
      have future := extracted_future_zero unit target d steps steps le_rfl
      simp only [sourceResidual, extractedPrefix]
      rw [ite_eq_left (by omega), previous, pivot,
        normalized_cell_update unit (extractedPrefix unit target d steps)
          d steps cell (by omega) future]
      ring

theorem source_residual_pivot (unit target : ℕ → F) (d step : ℕ) :
    sourceResidual unit target d step step =
      extractedPrefix unit target d (step + 1) step := by
  rw [source_residual_invariant unit target d step step le_rfl]
  simp [extractedPrefix]

theorem extracted_coefficient_stable_after (unit target : ℕ → F)
    (d first last cell : ℕ) (visited : cell < first)
    (later : first ≤ last) :
    extractedPrefix unit target d last cell =
      extractedPrefix unit target d first cell := by
  induction last, later using Nat.le_induction with
  | base => rfl
  | succ last _ ih =>
      rw [extracted_prefix_stable unit target d last cell (by omega)]
      exact ih

theorem source_residual_visited_zero (unit target : ℕ → F)
    (d steps : ℕ) (constant : unit 0 = 1) :
    ∀ cell < steps, sourceResidual unit target d steps cell = 0 := by
  induction steps with
  | zero => intro cell impossible; omega
  | succ steps ih =>
      intro cell visited
      by_cases previous : cell < steps
      · simp [sourceResidual, Nat.not_le.mpr previous]
        exact ih cell previous
      · have pivot : cell = steps := by omega
        subst cell
        simp [sourceResidual,
          SEAEtaJTriangular.power_stream_constant_one unit constant]

noncomputable def extracted (coeff logarithm : ℕ → F) (d : ℕ) : ℕ → F :=
  extractedPrefix (wpUnit coeff) (expStream logarithm) d (d + 1)

noncomputable def kernelCoefficient
    (coeff logarithm : ℕ → F) (d degree : ℕ) : F :=
  if degree ≤ d then extracted coeff logarithm d (d - degree) else 0

/-- The value written at low-first kernel index `degree` by the literal
descending host loop is the canonical extracted coefficient. -/
theorem source_kernel_written_coefficient
    (coeff logarithm : ℕ → F) (d degree : ℕ) (inside : degree ≤ d) :
    sourceResidual (wpUnit coeff) (expStream logarithm) d
        (d - degree) (d - degree) =
      kernelCoefficient coeff logarithm d degree := by
  rw [source_residual_pivot]
  simp only [kernelCoefficient, extracted, ite_eq_left inside]
  exact (extracted_coefficient_stable_after
    (wpUnit coeff) (expStream logarithm) d
    (d - degree + 1) (d + 1) (d - degree)
    (by omega) (by omega)).symm

theorem extracted_first_cell (coeff logarithm : ℕ → F) (d : ℕ) :
    extracted coeff logarithm d 0 = 1 := by
  have first := extracted_prefix_correct
    (wpUnit coeff) (expStream logarithm) d (d + 1)
    (wp_unit_constant coeff) 0 (by omega)
  simp [normalizedPolynomialCell, exp_stream_constant] at first
  have unitpower : SEAEtaPowerStreams.powerStream (wpUnit coeff) d 0 = 1 :=
    SEAEtaJTriangular.power_stream_constant_one
      (wpUnit coeff) (wp_unit_constant coeff) d
  rw [unitpower, mul_one] at first
  exact first

theorem kernel_leading_coefficient_one
    (coeff logarithm : ℕ → F) (d : ℕ) :
    kernelCoefficient coeff logarithm d d = 1 := by
  simp [kernelCoefficient, extracted_first_cell]

theorem extracted_matches_all_retained_cells
    (coeff logarithm : ℕ → F) (d n : ℕ) (inside : n ≤ d) :
    normalizedPolynomialCell
      (wpUnit coeff) (extracted coeff logarithm d) d n =
        expStream logarithm n := by
  exact extracted_all_pole_cells (wpUnit coeff)
    (expStream logarithm) d (wp_unit_constant coeff) n inside

theorem kernel_residual_zero
    (coeff logarithm : ℕ → F) (d n : ℕ) (inside : n ≤ d) :
    expStream logarithm n -
      normalizedPolynomialCell
        (wpUnit coeff) (extracted coeff logarithm d) d n = 0 := by
  rw [extracted_matches_all_retained_cells coeff logarithm d n inside]
  simp

/-- The precise `y` array in the Python/C# Elkies hosts. Its first cell
uses the sum of distinct kernel abscissae; later cells compare the supplied
source and normalized-target Weierstrass coefficient arrays. -/
def elkiesLogarithm (ell : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients : ℕ → F) : ℕ → F
  | 0 => 0
  | 1 => -coordinateSum
  | k + 2 =>
      (((ell : ℕ) : F) * sourceCoefficients (k + 1) -
        targetCoefficients (k + 1)) /
          (((2 * (k + 1) + 1) * (2 * (k + 1) + 2) : ℕ) : F)

theorem elkies_logarithm_first (ell : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients : ℕ → F) :
    elkiesLogarithm ell coordinateSum sourceCoefficients targetCoefficients 1 =
      -coordinateSum := rfl

theorem elkies_logarithm_next (ell k : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients : ℕ → F) :
    elkiesLogarithm ell coordinateSum sourceCoefficients targetCoefficients (k + 2) =
      (((ell : ℕ) : F) * sourceCoefficients (k + 1) -
        targetCoefficients (k + 1)) /
          (((2 * (k + 1) + 1) * (2 * (k + 1) + 2) : ℕ) : F) := rfl

/-- Precise remaining algebraic-geometric interface for the section-8
kernel reconstruction. If a supplied monic kernel's substituted series
has the logarithmic derivative dictated by the supplied source and
normalized-target coefficient arrays, the literal host reconstruction
returns all of its coefficients. The derivative premise is *not* inferred from a
truncated residual; it must come from the finite-field isogeny theorem. -/
theorem source_kernel_recovers_actual_of_log_derivative
    (p d ell : ℕ) [Fact (Nat.Prime p)] (small : d < p)
    (coordinateSum : ZMod p)
    (sourceCoefficients targetCoefficients actualDescending : ℕ → ZMod p)
    (monic : actualDescending 0 = 1)
    (derivative : ∀ n, 0 < n → n ≤ d →
      ((n : ℕ) : ZMod p) *
          normalizedPolynomialCell
            (wpUnit sourceCoefficients) actualDescending d n =
        ∑ k ∈ Finset.range n,
          ((k + 1 : ℕ) : ZMod p) *
            elkiesLogarithm ell coordinateSum
              sourceCoefficients targetCoefficients (k + 1) *
            normalizedPolynomialCell
              (wpUnit sourceCoefficients) actualDescending d (n - 1 - k)) :
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm ell coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        actualDescending (d - degree) := by
  let logarithm := elkiesLogarithm ell coordinateSum
    sourceCoefficients targetCoefficients
  let target := normalizedPolynomialCell
    (wpUnit sourceCoefficients) actualDescending d
  have targetZero : target 0 = 1 := by
    have powerZero := power_stream_constant_one
      (wpUnit sourceCoefficients) (wp_unit_constant sourceCoefficients) d
    simp [target, normalizedPolynomialCell, powerZero, monic]
  have targetStep : ∀ n < d,
      target (n + 1) =
        (∑ k ∈ Finset.range (n + 1),
          ((k + 1 : ℕ) : ZMod p) * logarithm (k + 1) *
            target (n - k)) / (((n + 1 : ℕ) : ZMod p)) := by
    intro n within
    have nonzero : ((n + 1 : ℕ) : ZMod p) ≠ 0 :=
      SEAEtaNewton.prime_field_denominators p d small
        (n + 1) (by omega) (by omega)
    have identity := derivative (n + 1) (by omega) (by omega)
    have cancel : n + 1 - 1 = n := by omega
    apply (eq_div_iff nonzero).mpr
    simpa only [target, logarithm, cancel, mul_comm] using identity
  have targetEq := exp_stream_unique_prefix logarithm target d
    targetZero targetStep
  have representation : ∀ cell ≤ d,
      normalizedPolynomialCell
        (wpUnit sourceCoefficients) actualDescending d cell =
          expStream logarithm cell := by
    intro cell inside
    exact targetEq cell inside
  have recovered := extracted_matches_polynomial
    (wpUnit sourceCoefficients) (expStream logarithm)
    actualDescending d (wp_unit_constant sourceCoefficients)
    (by intro cell inside; exact representation cell inside)
  intro degree inside
  have cell := recovered (d - degree) (by omega)
  simpa only [kernelCoefficient, extracted, logarithm,
    ite_eq_left inside] using cell

end Cryptopals.SEAElkiesKernelSeriesExtraction
