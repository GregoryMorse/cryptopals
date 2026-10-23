import SEAElkiesOdeArrayModel
import SEAElkiesOdeLow
import SEAElkiesHostTargetCells
import SEAFieldKernelPrefix59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! Differentiate the pole-cleared energy equation without losing its
finite precision. This derives the direct quadratic-convolution recurrence
used by both hosts from the independently implemented ODE array. -/
namespace Cryptopals.SEAWeierstrassConvolution59

open SEAElkiesEvenOde SEAElkiesOdeUniqueness SEAElkiesOdeHostSums
open SEAElkiesOdeManualSeries SEAElkiesOdeArrayModel SEAElkiesOdeLow

variable {F : Type*} [Field F]

noncomputable def euler (U : PowerSeries F) : PowerSeries F :=
  PowerSeries.X * PowerSeries.derivative U

noncomputable def energy (U : PowerSeries F) (a b : F) : PowerSeries F :=
  (euler U-U)^2-U^3-PowerSeries.C a*PowerSeries.X^2*U-PowerSeries.C b*PowerSeries.X^3

noncomputable def secondResidual (U : PowerSeries F) (a : F) : PowerSeries F :=
  PowerSeries.C 2*euler (euler U)-PowerSeries.C 5*euler U+
    PowerSeries.C 3*U-PowerSeries.C 3*U^2-PowerSeries.C a*PowerSeries.X^2

theorem euler_sub (U V : PowerSeries F) : euler (U-V)=euler U-euler V := by
  simp only [euler, map_sub, mul_sub]

theorem euler_mul (U V : PowerSeries F) : euler (U*V)=U*euler V+V*euler U := by
  simp only [euler, PowerSeries.derivative.leibniz, smul_eq_mul]
  ring

theorem euler_pow (U : PowerSeries F) (n : ℕ) :
    euler (U^n)=(n:PowerSeries F)*U^(n-1)*euler U := by
  rw [euler, PowerSeries.derivative_pow]
  simp only [euler]
  ring

theorem euler_C (a : F) : euler (PowerSeries.C a)=0 := by simp [euler]
theorem euler_X : euler (PowerSeries.X : PowerSeries F)=PowerSeries.X := by simp [euler]

theorem energy_derivative_factor (U : PowerSeries F) (a b : F) :
    euler (energy U a b)-3*energy U a b=(euler U-U)*secondResidual U a := by
  simp only [energy, euler_sub, euler_pow, euler_mul, euler_C, euler_X,
    secondResidual, map_ofNat]
  norm_num
  ring

theorem coeff_euler (U : PowerSeries F) (n : ℕ) :
    PowerSeries.coeff n (euler U)=(n:F)*PowerSeries.coeff n U := coeff_X_derivative U n

theorem second_residual_prefix (U : PowerSeries F) (a b : F) (degree : ℕ)
    (constant : PowerSeries.coeff 0 U=1)
    (ode : ∀ n ≤ degree, PowerSeries.coeff n (energy U a b)=0) :
    ∀ n ≤ degree, PowerSeries.coeff n (secondResidual U a)=0 := by
  intro n within
  induction n using Nat.strong_induction_on with
  | h n ih =>
    have productZero : PowerSeries.coeff n (secondResidual U a*(euler U-U))=0 := by
      rw [mul_comm, ← energy_derivative_factor U a b]
      simp only [map_sub, coeff_euler, show (3:PowerSeries F)=PowerSeries.C (3:F) from rfl,
        PowerSeries.coeff_C_mul, ode n within, mul_zero, sub_self]
    rw [coeff_mul_left_prefix_zero _ _ n (fun i hi => ih i hi (by omega))] at productZero
    have constantDerivative : PowerSeries.coeff 0 (euler U-U)=(-1:F) := by
      rw [map_sub, coeff_euler, constant]
      simp
    rw [constantDerivative] at productZero
    simpa using productZero

theorem strip_sum_endpoints (f : ℕ → F) (n : ℕ) (positive : 0<n) :
    (∑ i ∈ Finset.range (n+1),f i)=
      f 0+(∑ i ∈ Finset.range (n-1),f (i+1))+f n := by
  rw [Finset.sum_range_succ]
  have shape : n-1+1=n := by omega
  conv_lhs => lhs; rw [← shape, Finset.sum_range_succ']
  ring

theorem square_interior (U : PowerSeries F) (n : ℕ) (large : 3≤n)
    (constant : PowerSeries.coeff 0 U=1) (first : PowerSeries.coeff 1 U=0) :
    PowerSeries.coeff n (U^2)=2*PowerSeries.coeff n U+
      ∑ h ∈ Finset.range (n-3),PowerSeries.coeff (h+2) U*PowerSeries.coeff (n-2-h) U := by
  rw [square_as_host_sum, strip_sum_endpoints _ n (by omega)]
  have middle := strip_sum_endpoints
    (fun i => PowerSeries.coeff (i+1) U*PowerSeries.coeff (n-(i+1)) U) (n-2) (by omega)
  have indexShape : n-2+1=n-1 := by omega
  rw [indexShape] at middle
  rw [middle]
  have indexShape2 : n-2-1=n-3 := by omega
  have indexShape3 : n-(n-1)=1 := by omega
  simp only [indexShape2, indexShape3, Nat.sub_zero, Nat.sub_self,
    constant, first, zero_mul, mul_zero, zero_add, add_zero, one_mul, mul_one]
  have same : (∑ i ∈ Finset.range (n-3),
      PowerSeries.coeff (i+1+1) U*PowerSeries.coeff (n-(i+1+1)) U)=
      ∑ i ∈ Finset.range (n-3),PowerSeries.coeff (i+2) U*PowerSeries.coeff (n-2-i) U := by
    apply Finset.sum_congr rfl
    intro i hi
    have subIndex : n-(i+1+1)=n-2-i := by omega
    simp only [subIndex, show i+1+1=i+2 by omega]
  rw [same]
  ring

theorem direct_recurrence_of_ode (U : PowerSeries F) (a b : F) (degree k : ℕ)
    (large : 3≤k) (within : k+1≤degree)
    (constant : PowerSeries.coeff 0 U=1) (first : PowerSeries.coeff 1 U=0)
    (ode : ∀ n ≤ degree, PowerSeries.coeff n (energy U a b)=0) :
    ((k:F)-2)*(2*(k:F)+3)*PowerSeries.coeff (k+1) U=
      3*∑ h ∈ Finset.range (k-2),
        PowerSeries.coeff (h+2) U*PowerSeries.coeff (k-1-h) U := by
  have residual := second_residual_prefix U a b degree constant ode (k+1) within
  simp only [secondResidual, map_sub, map_add, PowerSeries.coeff_C_mul,
    coeff_euler] at residual
  rw [square_interior U (k+1) (by omega) constant first] at residual
  have zero : PowerSeries.coeff (k+1) (PowerSeries.X^2 : PowerSeries F)=0 := by
    simp [PowerSeries.coeff_X_pow, show k+1≠2 by omega]
  rw [zero] at residual
  have length : k+1-3=k-2 := by omega
  have subIndex : ∀ h, k+1-2-h=k-1-h := by omega
  simp only [length, subIndex, Nat.cast_add, Nat.cast_one] at residual
  linear_combination residual

noncomputable def directCoefficient (a b : F) : ℕ → F
  | 0 => 0
  | 1 => -a/5
  | 2 => -b/7
  | k+3 =>
      3*(∑ h : Fin (k+1),directCoefficient a b (h.val+1)*directCoefficient a b (k+1-h.val)) /
        (((k+1:ℕ):F)*((2*(k+3)+3:ℕ):F))
termination_by k => k
decreasing_by all_goals omega

theorem direct_coefficient_matches_ode (U : PowerSeries F) (a b : F) (degree : ℕ)
    (constant : PowerSeries.coeff 0 U=1) (first : PowerSeries.coeff 1 U=0)
    (denominators : ∀ n, 0<n → n≤2*degree+1 → (n:F)≠0)
    (ode : ∀ n ≤ degree, PowerSeries.coeff n (energy U a b)=0) :
    ∀ k<degree, directCoefficient a b k=PowerSeries.coeff (k+1) U := by
  have original (n : ℕ) (within : n≤degree) :
      PowerSeries.coeff n ((evenOdeDerivative U)^2)=
      PowerSeries.coeff n (U^3+PowerSeries.C a*PowerSeries.X^2*U+
        PowerSeries.C b*PowerSeries.X^3) := by
    have h := ode n within
    apply sub_eq_zero.mp
    simpa only [energy, euler, evenOdeDerivative, map_sub, map_add,
      sub_add_eq_sub_sub] using h
  intro k within
  induction k using Nat.strong_induction_on with
  | h k ih =>
    match k with
    | 0 => simpa only [directCoefficient] using first.symm
    | 1 =>
      rw [directCoefficient]
      apply (div_eq_iff (denominators 5 (by omega) (by omega))).mpr
      have h := ode_second_coefficient U a b constant first (original 2 (by omega))
      linear_combination -h
    | 2 =>
      rw [directCoefficient]
      apply (div_eq_iff (denominators 7 (by omega) (by omega))).mpr
      have h := ode_third_coefficient U a b constant first (original 3 (by omega))
      linear_combination -h
    | k+3 =>
      rw [directCoefficient]
      have denominator := mul_ne_zero
        (denominators (k+1) (by omega) (by omega))
        (denominators (2*(k+3)+3) (by omega) (by omega))
      apply (div_eq_iff denominator).mpr
      have sums : (∑ h : Fin (k+1),
          directCoefficient a b (h.val+1)*directCoefficient a b (k+1-h.val))=
          ∑ h ∈ Finset.range (k+1),
            PowerSeries.coeff (h+2) U*PowerSeries.coeff (k+2-h) U := by
        calc
          _ = ∑ h : Fin (k+1),
              PowerSeries.coeff (h.val+2) U*PowerSeries.coeff (k+2-h.val) U := by
            apply Finset.sum_congr rfl
            intro h member
            have bound := h.isLt
            rw [ih (h.val+1) (by omega) (by omega), ih (k+1-h.val) (by omega) (by omega)]
            have rightIndex : k+1-h.val+1=k+2-h.val := by omega
            simp only [rightIndex, show h.val+1+1=h.val+2 by omega]
          _ = _ := Fin.sum_univ_eq_sum_range
            (fun h : ℕ => PowerSeries.coeff (h+2) U*PowerSeries.coeff (k+2-h) U) (k+1)
      rw [sums]
      have recurrence := direct_recurrence_of_ode U a b degree (k+3) (by omega)
        (by omega) constant first ode
      simp only [show k+3-2=k+1 by omega, show k+3-1=k+2 by omega] at recurrence
      push_cast
      push_cast at recurrence
      linear_combination -recurrence

theorem host_first_zero (a b : F) (m : ℕ) : hostRows a b m 1=0 := by
  induction m with
  | zero => simp [hostRows]
  | succ m ih =>
    rw [hostRows, Function.update_of_ne (by omega : 1≠m+2)]
    exact ih

theorem direct_and_ode_host_coefficients (a b : F) (degree : ℕ) (positive : 0<degree)
    (denominators : ∀ n, 0<n → n≤2*degree+1 → (n:F)≠0) :
    ∀ k<degree, directCoefficient a b k=hostRows a b (degree-1) (k+1) := by
  have size : degree-1+1=degree := by omega
  have first : PowerSeries.coeff 1 (manualSeries a b degree)=0 := by
    rw [← size, ← host_rows_refine_manual_series]
    exact host_first_zero a b (degree-1)
  intro k within
  rw [host_rows_refine_manual_series, size]
  apply direct_coefficient_matches_ode _ a b degree (manual_series_constant a b degree)
    first denominators _ k within
  intro n hn
  have h := manual_series_ode_prefix a b degree
    (fun i _ hi => denominators (2*i+1) (by omega) (by omega)) n hn
  simpa only [energy, euler, SEAElkiesOdeUniqueness.odeResidual, evenOdeDerivative,
    map_sub, map_add, sub_add_eq_sub_sub] using h

theorem prime_extension_direct_and_ode (p degree : ℕ) [Fact (Nat.Prime p)]
    [Algebra (ZMod p) F] (large : 2*degree+1<p) (positive : 0<degree) (a b : F) :
    ∀ k<degree, directCoefficient a b k=hostRows a b (degree-1) (k+1) := by
  apply direct_and_ode_host_coefficients a b degree positive
  intro n hn within zero
  have nonzero := SEAEtaNewton.prime_field_denominators p (2*degree+1) large n hn within
  apply nonzero
  apply (algebraMap (ZMod p) F).injective
  simpa only [map_natCast, map_zero] using zero

theorem direct_kernel_coefficient_eq_ode (d ell j : ℕ) (positive : 0<d)
    (a b targetA targetB coordinateSum : F)
    (denominators : ∀ n, 0<n → n≤2*d+1 → (n:F)≠0) :
    SEAElkiesKernelSeriesExtraction.kernelCoefficient (directCoefficient a b)
      (SEAElkiesKernelSeriesExtraction.elkiesLogarithm ell coordinateSum
        (directCoefficient a b) (directCoefficient targetA targetB)) d j =
    SEAElkiesKernelSeriesExtraction.kernelCoefficient
      (SEAElkiesHostTargetCells.hostCurveCoefficient a b d)
      (SEAElkiesKernelSeriesExtraction.elkiesLogarithm ell coordinateSum
        (SEAElkiesHostTargetCells.hostCurveCoefficient a b d)
        (SEAElkiesHostTargetCells.hostCurveCoefficient targetA targetB d)) d j := by
  apply SEAFieldKernelPrefix59.kernel_coefficient_eq_of_inputs_prefix
  · exact direct_and_ode_host_coefficients a b d positive denominators
  · intro k _ within
    exact direct_and_ode_host_coefficients targetA targetB d positive denominators k within

end Cryptopals.SEAWeierstrassConvolution59
