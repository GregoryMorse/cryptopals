import SEAExpressionPolynomial59
import SchoofTorsionRing

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! A single integer-polynomial encoding of division-polynomial
divisibility by an arbitrary monic degree-d kernel. Universal monic
reduction adds no rational inverses, and commutes with specialization. -/
namespace Cryptopals.SEAUniversalKernelRemainder59

open Polynomial

abbrev Variables (d : ℕ) := Fin 2 ⊕ Fin d
abbrev IntegerCoefficients (d : ℕ) := MvPolynomial (Variables d) ℤ

noncomputable def universalCurve (d : ℕ) : WeierstrassCurve (IntegerCoefficients d) :=
  SchoofTorsionRing.shortCurve (MvPolynomial.X (Sum.inl 0)) (MvPolynomial.X (Sum.inl 1))

noncomputable def universalKernel (d : ℕ) : Polynomial (IntegerCoefficients d) :=
  Polynomial.X^d + ∑ i : Fin d, Polynomial.monomial i.val (MvPolynomial.X (Sum.inr i))

noncomputable def universalRemainder (d ell : ℕ) : Polynomial (IntegerCoefficients d) :=
  (universalCurve d).preΨ (ell:Int) %ₘ universalKernel d

theorem universal_kernel_degree_le (d : ℕ) : (universalKernel d).natDegree≤d := by
  unfold universalKernel
  apply Polynomial.natDegree_add_le_of_degree_le
  · simp
  · apply Polynomial.natDegree_sum_le_of_forall_le
    intro i _
    exact (Polynomial.natDegree_monomial_le _).trans (Nat.le_of_lt i.isLt)

theorem universal_kernel_top (d : ℕ) : (universalKernel d).coeff d=1 := by
  classical
  simp only [universalKernel, Polynomial.coeff_add, Polynomial.coeff_X_pow_self,
    Polynomial.finsetSum_coeff]
  have zero : (∑ i : Fin d, (Polynomial.monomial i.val
      (MvPolynomial.X (Sum.inr i)) : Polynomial (IntegerCoefficients d)).coeff d)=0 := by
    apply Finset.sum_eq_zero
    intro i _
    simp [Polynomial.coeff_monomial, show i.val≠d from Nat.ne_of_lt i.isLt]
  rw [zero, add_zero]

theorem universal_kernel_monic (d : ℕ) : (universalKernel d).Monic :=
  Polynomial.monic_of_natDegree_le_of_coeff_eq_one d
    (universal_kernel_degree_le d) (universal_kernel_top d)

variable {F : Type*} [Field F]

def assignment (d : ℕ) (a b : F) (coefficients : Fin d → F) : Variables d → F
  | .inl i => if i=0 then a else b
  | .inr i => coefficients i

noncomputable def specialize (d : ℕ) (a b : F) (coefficients : Fin d → F) :
    IntegerCoefficients d →+* F :=
  MvPolynomial.eval₂Hom (Int.castRingHom F) (assignment d a b coefficients)

theorem universal_curve_map (d : ℕ) (a b : F) (coefficients : Fin d → F) :
    (universalCurve d).map (specialize d a b coefficients)=SchoofTorsionRing.shortCurve a b := by
  ext <;> simp [universalCurve, SchoofTorsionRing.shortCurve, WeierstrassCurve.map,
    specialize, assignment]

theorem universal_kernel_map (d : ℕ) (a b : F) (K : Polynomial F)
    (monic : K.Monic) (degree : K.natDegree=d) :
    (universalKernel d).map (specialize d a b (fun i => K.coeff i.val))=K := by
  classical
  have top : K.coeff d=1 := by rw [← degree]; exact monic.coeff_natDegree
  have expansion := K.as_sum_range_C_mul_X_pow' (show K.natDegree<d+1 by omega)
  rw [Finset.sum_range_succ, top, Polynomial.C_1, one_mul] at expansion
  simp only [universalKernel, Polynomial.map_add, Polynomial.map_pow, Polynomial.map_X,
    Polynomial.map_sum, Polynomial.map_monomial, specialize, MvPolynomial.eval₂Hom_X', assignment]
  rw [Fin.sum_univ_eq_sum_range (fun n => Polynomial.monomial n (K.coeff n)) d]
  simpa only [Polynomial.C_mul_X_pow_eq_monomial, add_comm] using expansion.symm

theorem universal_remainder_specializes (d ell : ℕ) (a b : F) (K : Polynomial F)
    (monic : K.Monic) (degree : K.natDegree=d) :
    (universalRemainder d ell).map (specialize d a b (fun i => K.coeff i.val))=
      (SchoofTorsionRing.shortCurve a b).preΨ (ell:Int) %ₘ K := by
  rw [universalRemainder, Polynomial.map_modByMonic _ (universal_kernel_monic d),
    universal_kernel_map d a b K monic degree, ← WeierstrassCurve.map_preΨ, universal_curve_map]

end Cryptopals.SEAUniversalKernelRemainder59
