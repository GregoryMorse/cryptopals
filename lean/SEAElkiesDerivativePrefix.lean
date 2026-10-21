import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false

/-! The positive-characteristic integration step for the Elkies host.
For its even parameter `t=z²`, the source-to-target second derivative uses
`Q+2tQ'`, whose degree-`k` coefficient is `(2k+1)Qₖ`. Accepted host
divisions make exactly these factors invertible. A separate ordinary
derivative-prefix lemma records the familiar `d<p` case; neither result
claims global injectivity of differentiation in characteristic `p`. -/
namespace Cryptopals.SEAElkiesDerivativePrefix

open SEAElkiesKernelSeriesExtraction
open SEAEtaJTriangular

/-- Equality of derivatives and constant terms determines all coefficients
through `d<p`, with no implicit characteristic-zero assumption. -/
theorem derivative_agreement_prefix
    (p d : ℕ) [Fact (Nat.Prime p)] (small : d < p)
    (Q R : PowerSeries (ZMod p))
    (constant : PowerSeries.coeff 0 Q = PowerSeries.coeff 0 R)
    (derivative : ∀ n < d,
      PowerSeries.coeff n (PowerSeries.derivative Q) =
        PowerSeries.coeff n (PowerSeries.derivative R)) :
    ∀ n ≤ d, PowerSeries.coeff n Q = PowerSeries.coeff n R := by
  intro n within
  cases n with
  | zero => exact constant
  | succ k =>
    have h := derivative k (by omega)
    rw [PowerSeries.coeff_derivative,
      PowerSeries.coeff_derivative] at h
    have nonzero : ((k + 1 : ℕ) : ZMod p) ≠ 0 :=
      SEAEtaNewton.prime_field_denominators p d small
        (k + 1) (by omega) (by omega)
    apply mul_right_cancel₀ nonzero
    simpa only [Nat.cast_add, Nat.cast_one] using h

/-- Multiplication by an arbitrary series preserves equality of the
known coefficient prefix. -/
theorem product_agreement_prefix
    {R : Type*} [CommSemiring R]
    (Q S H : PowerSeries R) (d : ℕ)
    (agreement : ∀ k < d,
      PowerSeries.coeff k Q = PowerSeries.coeff k S)
    (n : ℕ) (inside : n < d) :
    PowerSeries.coeff n (Q * H) = PowerSeries.coeff n (S * H) := by
  rw [PowerSeries.coeff_mul, PowerSeries.coeff_mul]
  apply Finset.sum_congr rfl
  intro pair membership
  have total := Finset.HasAntidiagonal.mem_antidiagonal.mp membership
  rw [agreement pair.1 (by omega)]

/-- If `Q(t)` is the derivative of a logarithm in `t=z²`, then
`2(Q+2tQ')` is its second derivative in `z`. The factor two is kept
outside this normalized operator. -/
noncomputable def evenSecondLogOperator
    {F : Type*} [Field F] (Q : PowerSeries F) : PowerSeries F :=
  Q + PowerSeries.C (2 : F) * PowerSeries.X * PowerSeries.derivative Q

theorem even_second_log_coefficient
    {F : Type*} [Field F] (Q : PowerSeries F) (k : ℕ) :
    PowerSeries.coeff k (evenSecondLogOperator Q) =
      ((2 * k + 1 : ℕ) : F) * PowerSeries.coeff k Q := by
  rw [evenSecondLogOperator, map_add, mul_assoc,
    PowerSeries.coeff_C_mul]
  have hX : PowerSeries.coeff k
      (PowerSeries.X * PowerSeries.derivative Q) =
        if 1 ≤ k then PowerSeries.coeff (k - 1)
          (PowerSeries.derivative Q) else 0 := by
    simpa only [pow_one] using
      (PowerSeries.coeff_X_pow_mul' (PowerSeries.derivative Q) 1 k)
  rw [hX]
  cases k with
  | zero => simp
  | succ k =>
    simp only [Nat.reduceLeDiff, ite_true,
      PowerSeries.coeff_derivative]
    have hs : k + 1 - 1 + 1 = k + 1 := by omega
    rw [hs]
    push_cast
    ring

/-- The normalized even-parameter second-derivative equation determines
the log-derivative prefix exactly when every `2k+1` needed by the host is
invertible. This is the precise positive-characteristic integration gate. -/
theorem even_second_agreement_prefix
    {F : Type*} [Field F]
    (Q R : PowerSeries F) (d : ℕ)
    (accepted : ∀ k < d, ((2 * k + 1 : ℕ) : F) ≠ 0)
    (second : ∀ k < d,
      PowerSeries.coeff k (evenSecondLogOperator Q) =
        PowerSeries.coeff k (evenSecondLogOperator R)) :
    ∀ k < d, PowerSeries.coeff k Q = PowerSeries.coeff k R := by
  intro k within
  have h := second k within
  rw [even_second_log_coefficient,
    even_second_log_coefficient] at h
  exact mul_left_cancel₀ (accepted k within) h

/-- The weighted second-derivative identity from the even Weierstrass
parameter implies the exact kernel-extraction recurrence. The accepted
odd denominators make this valid in finite characteristic. -/
theorem even_second_implies_host_cells
    {F : Type*} [Field F]
    (unit coefficients logarithm : ℕ → F) (d : ℕ)
    (Q : PowerSeries F)
    (accepted : ∀ k < d, ((2 * k + 1 : ℕ) : F) ≠ 0)
    (second : ∀ k < d,
      PowerSeries.coeff k (evenSecondLogOperator Q) =
        PowerSeries.coeff k
          (evenSecondLogOperator
            (PowerSeries.derivative
              (SEAEtaFormalLaurent.formalPower logarithm))))
    (first :
      PowerSeries.derivative
          (normalizedKernelSeries unit coefficients d) =
        Q * normalizedKernelSeries unit coefficients d)
    (n : ℕ) (positive : 0 < n) (within : n ≤ d) :
    (n : F) * normalizedPolynomialCell unit coefficients d n =
      ∑ k ∈ Finset.range n,
        ((k + 1 : ℕ) : F) * logarithm (k + 1) *
          normalizedPolynomialCell unit coefficients d (n - 1 - k) := by
  let H := normalizedKernelSeries unit coefficients d
  let L := SEAEtaFormalLaurent.formalPower logarithm
  let R := PowerSeries.derivative L
  have hprefix := even_second_agreement_prefix Q R d accepted second
  have hproduct := product_agreement_prefix Q R H d hprefix
    (n - 1) (by omega)
  have h := congrArg (PowerSeries.coeff (n - 1)) first
  rw [normalized_kernel_series_derivative_coefficient unit coefficients d n
      positive within] at h
  change (n : F) * normalizedPolynomialCell unit coefficients d n =
    PowerSeries.coeff (n - 1) (Q * H) at h
  rw [hproduct,
    normalized_kernel_log_product_coefficient unit coefficients logarithm
      d n positive within] at h
  exact h

/-- Each later host logarithm cell satisfies its undivided integration
equation. The denominator is exactly the one the implementation inverts. -/
theorem elkies_logarithm_undivided
    {F : Type*} [Field F]
    (ell : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients : ℕ → F)
    (k : ℕ) (positive : 0 < k)
    (accepted : (((2 * k + 1) * (2 * k + 2) : ℕ) : F) ≠ 0) :
    (((2 * k + 1) * (2 * k + 2) : ℕ) : F) *
        elkiesLogarithm ell coordinateSum
          sourceCoefficients targetCoefficients (k + 1) =
      (ell : F) * sourceCoefficients k - targetCoefficients k := by
  have hk : k - 1 + 1 = k := by omega
  have hk' : k - 1 + 2 = k + 1 := by omega
  rw [← hk', elkies_logarithm_next, hk]
  exact mul_div_cancel₀ _ accepted

/-- The host logarithm's weighted second derivative has exactly the
source-minus-target coefficient specified by Schoof's normalized Vélu
identity. This is the coefficient equation the remaining geometric proof
must establish for the actual quotient. -/
theorem elkies_logarithm_even_second_coefficient
    {F : Type*} [Field F]
    (ell : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients : ℕ → F)
    (k : ℕ) (positive : 0 < k)
    (accepted : (((2 * k + 1) * (2 * k + 2) : ℕ) : F) ≠ 0) :
    (2 : F) * PowerSeries.coeff k
        (evenSecondLogOperator
          (PowerSeries.derivative
            (SEAEtaFormalLaurent.formalPower
              (elkiesLogarithm ell coordinateSum
                sourceCoefficients targetCoefficients)))) =
      (ell : F) * sourceCoefficients k - targetCoefficients k := by
  rw [even_second_log_coefficient, PowerSeries.coeff_derivative]
  simp only [SEAEtaFormalLaurent.formalPower, PowerSeries.coeff_mk]
  have h := elkies_logarithm_undivided ell coordinateSum
    sourceCoefficients targetCoefficients k positive accepted
  calc
    (2 : F) * (((2 * k + 1 : ℕ) : F) *
        (elkiesLogarithm ell coordinateSum
          sourceCoefficients targetCoefficients (k + 1) *
            ((k : F) + 1))) =
      (((2 * k + 1) * (2 * k + 2) : ℕ) : F) *
        elkiesLogarithm ell coordinateSum
          sourceCoefficients targetCoefficients (k + 1) := by
      push_cast
      ring
    _ = _ := h

/-- The integration constant is the negative sum of distinct kernel
abscissae, matching the first host logarithm cell. -/
theorem elkies_logarithm_even_second_constant
    {F : Type*} [Field F]
    (ell : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients : ℕ → F) :
    PowerSeries.coeff 0
        (evenSecondLogOperator
          (PowerSeries.derivative
            (SEAEtaFormalLaurent.formalPower
              (elkiesLogarithm ell coordinateSum
                sourceCoefficients targetCoefficients)))) =
      -coordinateSum := by
  rw [even_second_log_coefficient, PowerSeries.coeff_derivative]
  simp [SEAEtaFormalLaurent.formalPower, elkies_logarithm_first]

/-- Once the actual normalized quotient supplies the stated constant and
source-minus-target coefficients for its second invariant derivative,
all finite host cells follow. The denominator assumptions are exactly the
inversions accepted by the Python/C# extraction loops. -/
theorem source_target_second_implies_host_cells
    {F : Type*} [Field F]
    (ell d : ℕ) (coordinateSum : F)
    (sourceCoefficients targetCoefficients unit coefficients : ℕ → F)
    (Q : PowerSeries F) (two : (2 : F) ≠ 0)
    (accepted : ∀ k, 0 < k → k < d →
      (((2 * k + 1) * (2 * k + 2) : ℕ) : F) ≠ 0)
    (constant : PowerSeries.coeff 0 (evenSecondLogOperator Q) =
      -coordinateSum)
    (later : ∀ k, 0 < k → k < d →
      (2 : F) * PowerSeries.coeff k (evenSecondLogOperator Q) =
        (ell : F) * sourceCoefficients k - targetCoefficients k)
    (first :
      PowerSeries.derivative
          (normalizedKernelSeries unit coefficients d) =
        Q * normalizedKernelSeries unit coefficients d)
    (n : ℕ) (positive : 0 < n) (within : n ≤ d) :
    (n : F) * normalizedPolynomialCell unit coefficients d n =
      ∑ k ∈ Finset.range n,
        ((k + 1 : ℕ) : F) *
          elkiesLogarithm ell coordinateSum
            sourceCoefficients targetCoefficients (k + 1) *
          normalizedPolynomialCell unit coefficients d (n - 1 - k) := by
  let Y := elkiesLogarithm ell coordinateSum
    sourceCoefficients targetCoefficients
  have odd : ∀ k < d, ((2 * k + 1 : ℕ) : F) ≠ 0 := by
    intro k hk
    by_cases zero : k = 0
    · subst k
      norm_num
    · have hprod := accepted k (by omega) hk
      have hcast : ((2 * k + 1 : ℕ) : F) *
          ((2 * k + 2 : ℕ) : F) ≠ 0 := by
        simpa only [Nat.cast_mul] using hprod
      exact (mul_ne_zero_iff.mp hcast).1
  have hsecond : ∀ k < d,
      PowerSeries.coeff k (evenSecondLogOperator Q) =
        PowerSeries.coeff k
          (evenSecondLogOperator
            (PowerSeries.derivative
              (SEAEtaFormalLaurent.formalPower Y))) := by
    intro k hk
    by_cases zero : k = 0
    · subst k
      rw [constant]
      exact (elkies_logarithm_even_second_constant ell coordinateSum
        sourceCoefficients targetCoefficients).symm
    · apply mul_left_cancel₀ two
      calc
        (2 : F) * PowerSeries.coeff k (evenSecondLogOperator Q) =
            (ell : F) * sourceCoefficients k - targetCoefficients k :=
          later k (by omega) hk
        _ = (2 : F) * PowerSeries.coeff k
            (evenSecondLogOperator
              (PowerSeries.derivative
                (SEAEtaFormalLaurent.formalPower Y))) := by
          exact (elkies_logarithm_even_second_coefficient ell coordinateSum
            sourceCoefficients targetCoefficients k (by omega)
              (accepted k (by omega) hk)).symm
  exact even_second_implies_host_cells unit coefficients Y d Q
    odd hsecond first n positive within

/-- A second-derivative quotient equation plus its integration constant
gives exactly the finite Elkies host recurrence through degree `d<p`.
This is the positive-characteristic integration step: no global formal
logarithm or unjustified characteristic-zero cancellation is used. -/
theorem second_derivative_implies_host_cells
    (p d : ℕ) [Fact (Nat.Prime p)] (small : d < p)
    (unit coefficients logarithm : ℕ → ZMod p)
    (Q : PowerSeries (ZMod p))
    (constant : PowerSeries.coeff 0 Q =
      PowerSeries.coeff 0
        (PowerSeries.derivative
          (SEAEtaFormalLaurent.formalPower logarithm)))
    (second : ∀ k < d,
      PowerSeries.coeff k (PowerSeries.derivative Q) =
        PowerSeries.coeff k
          (PowerSeries.derivative
            (PowerSeries.derivative
              (SEAEtaFormalLaurent.formalPower logarithm))))
    (first :
      PowerSeries.derivative
          (normalizedKernelSeries unit coefficients d) =
        Q * normalizedKernelSeries unit coefficients d)
    (n : ℕ) (positive : 0 < n) (within : n ≤ d) :
    (n : ZMod p) * normalizedPolynomialCell unit coefficients d n =
      ∑ k ∈ Finset.range n,
        ((k + 1 : ℕ) : ZMod p) * logarithm (k + 1) *
          normalizedPolynomialCell unit coefficients d (n - 1 - k) := by
  let H := normalizedKernelSeries unit coefficients d
  let L := SEAEtaFormalLaurent.formalPower logarithm
  let R := PowerSeries.derivative L
  have hprefix := derivative_agreement_prefix p d small Q R constant second
  have hproduct := product_agreement_prefix Q R H d
    (fun k hk => hprefix k (Nat.le_of_lt hk))
    (n - 1) (by omega)
  have h := congrArg (PowerSeries.coeff (n - 1)) first
  rw [normalized_kernel_series_derivative_coefficient unit coefficients d n
      positive within] at h
  change (n : ZMod p) * normalizedPolynomialCell unit coefficients d n =
    PowerSeries.coeff (n - 1) (Q * H) at h
  rw [hproduct,
    normalized_kernel_log_product_coefficient unit coefficients logarithm
      d n positive within] at h
  exact h

end Cryptopals.SEAElkiesDerivativePrefix
