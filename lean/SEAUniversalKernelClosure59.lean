import SEAUniversalKernelRemainder59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Scalar closure encoded by homogeneous polynomial substitution. The
universal identity clears every scalar-coordinate denominator before
monic reduction, so specializing it introduces no extra inverse guards. -/
namespace Cryptopals.SEAUniversalKernelClosure59

open Polynomial SEAUniversalKernelRemainder59

noncomputable def homogeneousSubstitution {R : Type*} [CommRing R]
    (d : ℕ) (K numerator denominator : Polynomial R) : Polynomial R :=
  ∑ j ∈ Finset.range (d+1), Polynomial.C (K.coeff j)*numerator^j*denominator^(d-j)

theorem homogeneous_substitution_map {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (d : ℕ) (K numerator denominator : Polynomial R) :
    (homogeneousSubstitution d K numerator denominator).map f =
      homogeneousSubstitution d (K.map f) (numerator.map f) (denominator.map f) := by
  simp only [homogeneousSubstitution, Polynomial.map_sum, Polynomial.map_mul,
    Polynomial.map_C, Polynomial.map_pow, Polynomial.coeff_map]

theorem homogeneous_substitution_eval {F : Type*} [Field F]
    (d : ℕ) (K numerator denominator : Polynomial F) (degree : K.natDegree≤d)
    (x : F) (nonzero : denominator.eval x≠0) :
    (homogeneousSubstitution d K numerator denominator).eval x =
      (denominator.eval x)^d*K.eval (numerator.eval x/denominator.eval x) := by
  classical
  rw [Polynomial.eval_eq_sum_range' (Nat.lt_succ_of_le degree), Finset.mul_sum]
  simp only [homogeneousSubstitution, Polynomial.eval_finsetSum, Polynomial.eval_mul,
    Polynomial.eval_C, Polynomial.eval_pow]
  apply Finset.sum_congr rfl
  intro j member
  have within : j≤d := by have := Finset.mem_range.mp member; omega
  have split : d=j+(d-j) := by omega
  rw [div_pow, split, pow_add]
  simp only [show j+(d-j)-j=d-j by omega]
  field_simp [nonzero]

noncomputable def universalClosure (d n : ℕ) : Polynomial (IntegerCoefficients d) :=
  homogeneousSubstitution d (universalKernel d) ((universalCurve d).Φ (n:Int))
    ((universalCurve d).ΨSq (n:Int))

noncomputable def universalClosureRemainder (d n : ℕ) : Polynomial (IntegerCoefficients d) :=
  universalClosure d n %ₘ universalKernel d

theorem universal_closure_specializes {F : Type*} [Field F]
    (d n : ℕ) (a b : F) (K : Polynomial F) (monic : K.Monic) (degree : K.natDegree=d) :
    (universalClosure d n).map (specialize d a b (fun i => K.coeff i.val)) =
      homogeneousSubstitution d K ((SchoofTorsionRing.shortCurve a b).Φ (n:Int))
        ((SchoofTorsionRing.shortCurve a b).ΨSq (n:Int)) := by
  rw [universalClosure, homogeneous_substitution_map, universal_kernel_map d a b K monic degree,
    ← WeierstrassCurve.map_Φ, ← WeierstrassCurve.map_ΨSq, universal_curve_map]

theorem universal_closure_remainder_specializes {F : Type*} [Field F]
    (d n : ℕ) (a b : F) (K : Polynomial F) (monic : K.Monic) (degree : K.natDegree=d) :
    (universalClosureRemainder d n).map (specialize d a b (fun i => K.coeff i.val)) =
      homogeneousSubstitution d K ((SchoofTorsionRing.shortCurve a b).Φ (n:Int))
        ((SchoofTorsionRing.shortCurve a b).ΨSq (n:Int)) %ₘ K := by
  rw [universalClosureRemainder, Polynomial.map_modByMonic _ (universal_kernel_monic d),
    universal_kernel_map d a b K monic degree, universal_closure_specializes d n a b K monic degree]

end Cryptopals.SEAUniversalKernelClosure59
