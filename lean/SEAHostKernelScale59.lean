import SEAHostArrayScale59
import SEAFieldHostKernel59
import SEAUnscaledKernel59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! The literal logarithm/exponential/descending kernel program commutes
with rational x-coordinate scaling, coefficient by coefficient. -/
namespace Cryptopals.SEAHostKernelScale59

open Polynomial SEASeriesScale59 SEAHostArrayScale59 SEAUnscaledKernel59
open SEAElkiesHostTargetCells SEAElkiesKernelSeriesExtraction SEAFieldHostKernel59

variable {F : Type*} [Field F]

theorem host_logarithm_scale (q a b targetA targetB coordinateSum : F) (d ell n : ℕ) :
    elkiesLogarithm ell (q*coordinateSum)
        (hostCurveCoefficient (q^2*a) (q^3*b) d)
        (hostCurveCoefficient (q^2*targetA) (q^3*targetB) d) n=
      dilate q (elkiesLogarithm ell coordinateSum (hostCurveCoefficient a b d)
        (hostCurveCoefficient targetA targetB d)) n := by
  have source := funext (host_curve_coefficient_scale q a b d)
  have target := funext (host_curve_coefficient_scale q targetA targetB d)
  rw [source, target]
  exact elkies_logarithm_scale q ell coordinateSum _ _ n

theorem host_kernel_coefficient_scale (q a b targetA targetB coordinateSum : F)
    (d ell degree : ℕ) :
    (hostKernel d ell (q^2*a) (q^3*b) (q^2*targetA) (q^3*targetB) (q*coordinateSum)).coeff degree=
      q^(d-degree)*(hostKernel d ell a b targetA targetB coordinateSum).coeff degree := by
  rw [host_kernel_coefficient, host_kernel_coefficient,
    funext (host_logarithm_scale q a b targetA targetB coordinateSum d ell),
    funext (host_curve_coefficient_scale q a b d)]
  exact kernel_coefficient_scale q _ _ d degree

theorem host_kernel_comp_scale (q a b targetA targetB coordinateSum : F) (d ell : ℕ) :
    (hostKernel d ell (q^2*a) (q^3*b) (q^2*targetA) (q^3*targetB) (q*coordinateSum)).comp (C q*X)=
      C (q^d)*hostKernel d ell a b targetA targetB coordinateSum := by
  apply Polynomial.ext
  intro degree
  rw [Polynomial.comp_C_mul_X_coeff, host_kernel_coefficient_scale, Polynomial.coeff_C_mul]
  by_cases within : degree≤d
  · have powers : q^(d-degree)*q^degree=q^d := by rw [← pow_add, Nat.sub_add_cancel within]
    calc
      _ = (q^(d-degree)*q^degree)*(hostKernel d ell a b targetA targetB coordinateSum).coeff degree := by ring
      _ = _ := by rw [powers]
  · have zero : (hostKernel d ell a b targetA targetB coordinateSum).coeff degree=0 := by
      rw [host_kernel_coefficient]
      simp only [kernelCoefficient, within, ite_false]
    rw [zero]
    ring

theorem host_kernel_unscale (q a b targetA targetB coordinateSum : F) (nonzero : q≠0) (d ell : ℕ) :
    unscale q d (hostKernel d ell (q^2*a) (q^3*b) (q^2*targetA) (q^3*targetB) (q*coordinateSum))=
      hostKernel d ell a b targetA targetB coordinateSum := by
  rw [unscale, host_kernel_comp_scale, ← mul_assoc, ← Polynomial.C_mul,
    ← mul_pow, inv_mul_cancel₀ nonzero, one_pow, Polynomial.C_1, one_mul]

end Cryptopals.SEAHostKernelScale59
