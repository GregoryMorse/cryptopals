import SEAElkiesTargetPrefix

set_option autoImplicit false

/-! Only the retained source and target cells can affect kernel recovery.
The proof follows finite convolution and the descending elimination loop,
so it applies to the literal host arrays as well as geometric streams. -/
namespace Cryptopals.SEAFieldKernelPrefix59

open SEAEtaPhase SEAEtaPowerStreams SEAEtaJTriangular SEAEtaJExtraction
open SEAElkiesKernelSeriesExtraction SEAElkiesTargetPrefix

variable {F : Type*} [Field F]

theorem power_stream_eq_of_prefix
    (left right : Nat → F) (d : Nat)
    (same : ∀ n ≤ d, left n = right n) (power : Nat) :
    ∀ n ≤ d, powerStream left power n = powerStream right power n := by
  induction power with
  | zero => intro n _; rfl
  | succ power ih =>
      intro n hn
      simp only [powerStream, convolutionCoefficient]
      apply Finset.sum_congr rfl
      intro k hk
      have hk' := Finset.mem_range.mp hk
      rw [ih k (by omega), same (n - k) (by omega)]

theorem normalized_cell_eq_of_unit_prefix
    (left right coefficients : Nat → F) (d weight n : Nat)
    (same : ∀ k ≤ d, left k = right k) (within : n ≤ d) :
    normalizedPolynomialCell left coefficients weight n =
      normalizedPolynomialCell right coefficients weight n := by
  unfold normalizedPolynomialCell
  apply Finset.sum_congr rfl
  intro k _
  rw [power_stream_eq_of_prefix left right d same (weight - k) (n - k) (by omega)]

theorem extracted_prefix_eq_of_inputs_prefix
    (leftUnit rightUnit leftTarget rightTarget : Nat → F) (d weight : Nat)
    (units : ∀ n ≤ d, leftUnit n = rightUnit n)
    (targets : ∀ n ≤ d, leftTarget n = rightTarget n)
    (steps : Nat) (within : steps ≤ d + 1) :
    extractedPrefix leftUnit leftTarget weight steps =
      extractedPrefix rightUnit rightTarget weight steps := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      rw [extractedPrefix, extractedPrefix, ih (by omega), targets steps (by omega),
        normalized_cell_eq_of_unit_prefix leftUnit rightUnit
          (extractedPrefix rightUnit rightTarget weight steps)
            d weight steps units (by omega)]

theorem logarithm_eq_of_inputs_prefix
    (ell d : Nat) (coordinateSum : F)
    (leftSource rightSource leftTarget rightTarget : Nat → F)
    (sources : ∀ k < d, leftSource k = rightSource k)
    (targets : ∀ k, 0 < k → k < d → leftTarget k = rightTarget k) :
    ∀ n ≤ d,
      elkiesLogarithm ell coordinateSum leftSource leftTarget n =
        elkiesLogarithm ell coordinateSum rightSource rightTarget n := by
  intro n hn
  cases n with
  | zero => rfl
  | succ n =>
      cases n with
      | zero => rfl
      | succ k =>
          simp only [elkiesLogarithm,
            sources (k + 1) (by omega), targets (k + 1) (by omega) (by omega)]

theorem kernel_coefficient_eq_of_inputs_prefix
    (ell d degree : Nat) (coordinateSum : F)
    (leftSource rightSource leftTarget rightTarget : Nat → F)
    (sources : ∀ k < d, leftSource k = rightSource k)
    (targets : ∀ k, 0 < k → k < d → leftTarget k = rightTarget k) :
    kernelCoefficient leftSource
        (elkiesLogarithm ell coordinateSum leftSource leftTarget) d degree =
      kernelCoefficient rightSource
        (elkiesLogarithm ell coordinateSum rightSource rightTarget) d degree := by
  have units : ∀ n ≤ d, wpUnit leftSource n = wpUnit rightSource n := by
    intro n hn
    cases n with
    | zero => rfl
    | succ n =>
        cases n with
        | zero => rfl
        | succ k => exact sources (k + 1) (by omega)
  have logs := logarithm_eq_of_inputs_prefix ell d coordinateSum
    leftSource rightSource leftTarget rightTarget sources targets
  have exps := exp_stream_eq_of_log_prefix
    (elkiesLogarithm ell coordinateSum leftSource leftTarget)
    (elkiesLogarithm ell coordinateSum rightSource rightTarget) d
      (fun n _ hn => logs n hn)
  have same := extracted_prefix_eq_of_inputs_prefix
    (wpUnit leftSource) (wpUnit rightSource)
    (expStream (elkiesLogarithm ell coordinateSum leftSource leftTarget))
    (expStream (elkiesLogarithm ell coordinateSum rightSource rightTarget))
      d d units exps (d + 1) le_rfl
  unfold kernelCoefficient extracted
  rw [same]

end Cryptopals.SEAFieldKernelPrefix59
