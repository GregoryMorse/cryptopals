import SEAAnalyticKernelNorm59
import SEAKernelProductSaturation59
import SEACompiledCyclicKernel59
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.MulByInt.DivisionPolynomialSeparable

set_option autoImplicit false
set_option maxHeartbeats 2200000
set_option linter.style.haveILetI false

/-! The compiled norm identity forces the product of all accepted
specialized eta kernels to be the actual division polynomial. It then
forces distinct actual subgroups, rather than assuming injectivity of the
root/kernel map. The all-root inverse-guard domain is explicit. -/
namespace Cryptopals.SEAAllAcceptedKernelProduct59

open Polynomial SEAEtaLocalizedNorm59 SEAEtaRationalExpression59
open SEACompiledCanonicalKernel59 SEACompiledSourceCurve59 SEACompiledDivisionTransfer59
open SEACompiledKernelProduct59 SEACompiledNormSpecialization59 SEAAnalyticKernelNorm59
open SEACanonicalDivisionFraction59 SEAEtaCanonicalModel59 SEAElkiesCyclicKernel

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem all_accepted_kernel_product {F I : Type*} [Field F] [Fintype I]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell)
    (f : Coefficients ell →+* F) (j : F) (eta : I → F) (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i)))
    (accepted : ∀ i : I, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
      (recoveryWitness ell terms)) :
    (SchoofTorsionRing.shortCurve (canonicalA j) (canonicalB j)).preΨ (ell : Int) =
      C (ell : F) * ∏ i : I, specializedKernel ell terms f (eta i) j := by
  classical
  haveI : Nonempty I := Fintype.card_pos_iff.mp (by omega)
  let index : I := Classical.choice inferInstance
  let h := Polynomial.eval₂RingHom f j
  have ordinary : h Polynomial.X-1728 ≠ 0 := by
    simpa only [h,Polynomial.coe_eval₂RingHom,Polynomial.eval₂_X] using
      (accepted_canonical_parameters ell terms f (eta index) j (accepted index)).2
  have ellNZ : (ell : F) ≠ 0 := mapped_small_integer_nonzero ell f ell (NeZero.pos ell) (by omega)
  have odd : ell%2=1 := Nat.odd_iff.mp ((Fact.out : Nat.Prime ell).odd_of_ne_two (by omega))
  have denominator := denominator_norm_specializes ell terms f j eta card factorization
  have normValue : (kernelNorm ell terms).map h = C (h (denominatorNorm ell terms)) *
      ∏ i : I, specializedKernel ell terms f (eta i) j := by
    rw [denominator]
    exact kernel_norm_specializes ell terms f j eta card factorization
  have normNZ : h (denominatorNorm ell terms) ≠ 0 :=
    (denominator_norm_nonzero_iff ell terms f j eta card factorization).mpr accepted
  have division := division_numerator_specializes ell h odd ordinary ellNZ
  have hX : h Polynomial.X=j := by simp only [h,Polynomial.coe_eval₂RingHom,Polynomial.eval₂_X]
  rw [hX] at division
  have mapped := congrArg (Polynomial.map h) (localized_kernel_norm_identity zeta ell terms primitive large)
  rw [Polynomial.map_mul,Polynomial.map_mul,Polynomial.map_C,Polynomial.map_C,normValue,division] at mapped
  have factorNZ : C (h (denominatorNorm ell terms))*C (h (divisionDenominator ell)) ≠ 0 :=
    mul_ne_zero (Polynomial.C_ne_zero.mpr normNZ)
      (Polynomial.C_ne_zero.mpr (division_denominator_nonzero ell h ordinary ellNZ))
  let psi := (SchoofTorsionRing.shortCurve (canonicalA j) (canonicalB j)).preΨ (ell : Int)
  have normalized : (∏ i : I, specializedKernel ell terms f (eta i) j) = psi*C (ell : F)⁻¹ := by
    apply mul_left_cancel₀ factorNZ
    calc
      _ = (C (h (denominatorNorm ell terms))*∏ i : I, specializedKernel ell terms f (eta i) j)*
          C (h (divisionDenominator ell)) := by ring
      _ = _ := mapped
      _ = _ := by ring
  calc
    psi = (psi*C (ell : F)⁻¹)*C (ell : F) := by
      rw [mul_assoc,← Polynomial.C_mul,inv_mul_cancel₀ ellNZ,Polynomial.C_1,mul_one]
    _ = C (ell : F)*∏ i : I, specializedKernel ell terms f (eta i) j := by rw [← normalized,mul_comm]

theorem all_accepted_subgroups_distinct {F I : Type} [Field F] [IsAlgClosed F] [DecidableEq F] [Fintype I]
    (zeta : ℂˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2 < ell)
    (f : Coefficients ell →+* F) (j : F) (eta : I → F) (card : Fintype.card I=ell+1)
    (factorization : SEAEtaUniversalNewton59.fiber ell terms j = ∏ i : I, (X-C (eta i)))
    (accepted : ∀ i : I, Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f j) (eta i))
      (recoveryWitness ell terms)) :
    ∃ generators : I → (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).Point,
      (∀ i, addOrderOf (generators i)=ell ∧ specializedKernel ell terms f (eta i) j =
        cyclicKernel WeierstrassCurve.Affine.Point.xCoord (generators i) ((ell-1)/2)) ∧
      Function.Injective (fun i => AddSubgroup.zmultiples (generators i)) := by
  classical
  haveI : Nonempty I := Fintype.card_pos_iff.mp (by omega)
  let index : I := Classical.choice inferInstance
  haveI := accepted_canonical_is_elliptic ell terms large f (eta index) j (accepted index)
  have roots (i : I) : (SEAEtaUniversalNewton59.fiber ell terms j).IsRoot (eta i) := by
    rw [factorization]
    simp only [Polynomial.IsRoot,Polynomial.eval_prod,Polynomial.eval_sub,Polynomial.eval_X,
      Polynomial.eval_C,Finset.prod_eq_zero_iff,Finset.mem_univ,true_and]
    exact ⟨i,sub_self _⟩
  choose generators orders kernels using (fun i =>
    SEACompiledCyclicKernel59.specialized_kernel_is_cyclic zeta ell terms primitive large f (eta i) j (roots i) (accepted i))
  refine ⟨generators,(fun i => ⟨orders i,kernels i⟩),?_⟩
  let W := SchoofTorsionRing.shortCurve (canonicalA j) (canonicalB j)
  haveI : W.IsElliptic := by
    change (QuadraticTwistCount.shortCurve (canonicalA j) (canonicalB j)).IsElliptic
    infer_instance
  have ellNZ : ((ell : Int) : F) ≠ 0 := by
    simpa only [Int.cast_natCast] using mapped_small_integer_nonzero ell f ell (NeZero.pos ell) (by omega)
  have squarefree : Squarefree (W.preΨ (ell : Int)) := (WeierstrassCurve.separable_preΨ W ellNZ).squarefree
  have divides : (∏ i : I, cyclicKernel WeierstrassCurve.Affine.Point.xCoord (generators i) ((ell-1)/2)) ∣
      W.preΨ (ell : Int) := by
    have productEqual : (∏ i : I, cyclicKernel WeierstrassCurve.Affine.Point.xCoord (generators i) ((ell-1)/2)) =
        ∏ i : I, specializedKernel ell terms f (eta i) j := by
      apply Finset.prod_congr rfl
      intro i _
      exact (kernels i).symm
    rw [productEqual,all_accepted_kernel_product zeta ell terms primitive large f j eta card factorization accepted]
    exact dvd_mul_left _ _
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d,equal⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  exact SEAKernelProductSaturation59.cyclic_subgroups_injective_of_product (canonicalA j) (canonicalB j)
    ((ell-1)/2) (by omega) generators (fun i => (orders i).trans shape) (W.preΨ (ell : Int)) squarefree divides

end Cryptopals.SEAAllAcceptedKernelProduct59
