import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false

/-! The Elkies host reads exactly target cells 1 through d-1. Its
logarithm, exponential, and triangular kernel extraction ignore every
target cell outside that finite prefix. -/
namespace Cryptopals.SEAElkiesTargetPrefix

open SEAElkiesKernelSeriesExtraction

variable {F : Type*} [Field F]

theorem logarithm_eq_of_target_prefix
    (ell d : ℕ) (coordinateSum : F)
    (source left right : ℕ → F)
    (same : ∀ k, 0 < k → k < d → left k = right k) :
    ∀ n ≤ d,
      elkiesLogarithm ell coordinateSum source left n =
        elkiesLogarithm ell coordinateSum source right n := by
  intro n within
  cases n with
  | zero => rfl
  | succ n =>
      cases n with
      | zero => rfl
      | succ k =>
          change
            (((ell : ℕ) : F) * source (k + 1) - left (k + 1)) /
                (((2 * (k + 1) + 1) * (2 * (k + 1) + 2) : ℕ) : F) =
              (((ell : ℕ) : F) * source (k + 1) - right (k + 1)) /
                (((2 * (k + 1) + 1) * (2 * (k + 1) + 2) : ℕ) : F)
          rw [same (k + 1) (by omega) (by omega)]

theorem exp_stream_eq_of_log_prefix
    (left right : ℕ → F) (d : ℕ)
    (same : ∀ n, 0 < n → n ≤ d → left n = right n) :
    ∀ n ≤ d, expStream left n = expStream right n := by
  have base : expStream right 0 = 1 := exp_stream_constant right
  have step : ∀ n < d,
      expStream right (n + 1) =
        (∑ k ∈ Finset.range (n + 1),
          ((k + 1 : ℕ) : F) * left (k + 1) *
            expStream right (n - k)) / (((n + 1 : ℕ) : F)) := by
    intro n within
    rw [exp_stream_source_recurrence]
    congr 1
    apply Finset.sum_congr rfl
    intro k membership
    rw [same (k + 1) (by omega)
      (by have hk := Finset.mem_range.mp membership; omega)]
  intro n within
  exact (exp_stream_unique_prefix left (expStream right) d base step n within).symm

theorem kernel_coefficient_eq_of_target_prefix
    (ell d degree : ℕ) (coordinateSum : F)
    (source left right : ℕ → F)
    (same : ∀ k, 0 < k → k < d → left k = right k) :
    kernelCoefficient source
        (elkiesLogarithm ell coordinateSum source left) d degree =
      kernelCoefficient source
        (elkiesLogarithm ell coordinateSum source right) d degree := by
  have hlog := logarithm_eq_of_target_prefix
    ell d coordinateSum source left right same
  have hexp := exp_stream_eq_of_log_prefix
    (elkiesLogarithm ell coordinateSum source left)
    (elkiesLogarithm ell coordinateSum source right) d
    (by intro n positive within; exact hlog n within)
  have hextracted := SEAEtaFiniteNewtonLoop.extracted_prefix_eq_of_target_prefix
    (wpUnit source)
    (expStream (elkiesLogarithm ell coordinateSum source left))
    (expStream (elkiesLogarithm ell coordinateSum source right))
    d (d + 1)
    (by intro n inside; exact hexp n (by omega))
  unfold kernelCoefficient extracted
  rw [hextracted]

end Cryptopals.SEAElkiesTargetPrefix
