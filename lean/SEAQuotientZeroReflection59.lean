import SchoofComponentInvariant
import SEAElkiesKernelBaseChange
import Mathlib.FieldTheory.Separable

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Reflect geometric vanishing back to the actual reduced pair zero.
Unsigned components require both y signs; signed components require the
literal constant-pair representation used after the source sign split.
The latter condition prevents treating u+v*y as a unique normal form after
the relation y=r(x) has been selected. -/
namespace Cryptopals.SEAQuotientZeroReflection59

open Polynomial SchoofTorsionRing SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesKernelBaseChange

variable {F E : Type*} [Field F] [Field E] [IsAlgClosed E]

theorem reduced_polynomial_zero (hom : F →+* E) (modulus value : F[X])
    (monic : modulus.Monic) (positive : 0<modulus.natDegree) (separable : modulus.Separable)
    (reduced : value %ₘ modulus=value)
    (vanishes : ∀ x : E, modulus.eval₂ hom x=0 → value.eval₂ hom x=0) : value=0 := by
  classical
  have mappedSeparable : (modulus.map hom).Separable := separable.map
  have splits : (modulus.map hom).Splits := IsAlgClosed.splits _
  have rootCard : (modulus.map hom).roots.toFinset.card=modulus.natDegree := by
    rw [Multiset.toFinset_card_of_nodup (Polynomial.nodup_roots mappedSeparable),
      ← splits.natDegree_eq_card_roots, Polynomial.natDegree_map_eq_of_injective hom.injective]
  have degree : value.natDegree<modulus.natDegree := by
    rw [← reduced]
    exact Polynomial.natDegree_modByMonic_lt _ monic (by
      intro equal
      simp only [equal, Polynomial.natDegree_one, lt_self_iff_false] at positive)
  apply Polynomial.map_injective hom hom.injective
  rw [Polynomial.map_zero]
  apply Polynomial.eq_zero_of_natDegree_lt_card_of_eval_eq_zero'
    (value.map hom) (modulus.map hom).roots.toFinset
  · intro x member
    have root := (Polynomial.mem_roots (monic.map hom).ne_zero).mp
      (Multiset.mem_toFinset.mp member)
    change (modulus.map hom).eval x = 0 at root
    rw [Polynomial.eval_map] at root ⊢
    exact vanishes x root
  · rw [rootCard, Polynomial.natDegree_map_eq_of_injective hom.injective]
    exact degree

theorem reduced_pair_zero (hom : F →+* E) (curve : F[X])
    (component : RuntimeComponent F) (value : Pair F[X])
    (monic : component.modulus.Monic) (positive : 0<component.modulus.natDegree)
    (separable : component.modulus.Separable) (twoNZ : (2:E)≠0)
    (inverse quotient : F[X]) (cubicCertificate : curve*inverse=component.modulus*quotient+1)
    (selected : ∀ r : F[X], component.yRoot=some r → component.modulus∣r^2-curve)
    (constantReduced : value.constant %ₘ component.modulus=value.constant)
    (timesYReduced : value.timesY %ₘ component.modulus=value.timesY)
    (linearized : ∀ r : F[X], component.yRoot=some r → value.timesY=0)
    (vanishes : ∀ x y : E, component.compatibleOver hom curve x y → evaluateAtHom hom x y value=0) :
    value=SchoofTorsionRing.zero := by
  cases sign : component.yRoot with
  | none =>
    have coordinates : ∀ x : E, component.modulus.eval₂ hom x=0 →
        value.constant.eval₂ hom x=0 ∧ value.timesY.eval₂ hom x=0 := by
      intro x root
      obtain ⟨y, square⟩ := IsAlgClosed.exists_pow_nat_eq (curve.eval₂ hom x) (show 0<2 by decide)
      have nonzeroY : y≠0 := by
        have inverseLaw := SchoofSplitExtension.inverse_at_root hom component.modulus curve
          inverse quotient x root cubicCertificate
        intro zeroY
        have zeroCurve : curve.eval₂ hom x=0 := by simpa only [zeroY, zero_pow (by decide : 2≠0)] using square.symm
        simp only [zeroCurve,zero_mul,zero_ne_one] at inverseLaw
      have plus := vanishes x y ⟨root,square,by simp only [sign]⟩
      have minus := vanishes x (-y) ⟨root,by simpa only [neg_sq] using square,by simp only [sign]⟩
      change value.constant.eval₂ hom x+value.timesY.eval₂ hom x*y=0 at plus
      change value.constant.eval₂ hom x+value.timesY.eval₂ hom x*(-y)=0 at minus
      have twice : (2:E)*value.timesY.eval₂ hom x*y=0 := by linear_combination plus-minus
      have timesYZero : value.timesY.eval₂ hom x=0 :=
        (mul_eq_zero.mp ((mul_eq_zero.mp twice).resolve_right nonzeroY)).resolve_left twoNZ
      exact ⟨by simpa only [timesYZero,zero_mul,add_zero] using plus,timesYZero⟩
    have constantZero := reduced_polynomial_zero hom component.modulus value.constant monic positive separable
      constantReduced (fun x root => (coordinates x root).1)
    have timesYZero := reduced_polynomial_zero hom component.modulus value.timesY monic positive separable
      timesYReduced (fun x root => (coordinates x root).2)
    exact Pair.ext constantZero timesYZero
  | some r =>
    have timesYZero := linearized r sign
    have constantZero : value.constant=0 := by
      apply reduced_polynomial_zero hom component.modulus value.constant monic positive separable constantReduced
      intro x root
      have equation := Polynomial.eval₂_eq_zero_of_dvd_of_eval₂_eq_zero hom x (selected r sign) root
      have square : (r.eval₂ hom x)^2=curve.eval₂ hom x := by
        simpa only [Polynomial.eval₂_sub,Polynomial.eval₂_pow,sub_eq_zero] using equation
      have zeroValue := vanishes x (r.eval₂ hom x) ⟨root,square,by simp only [sign]⟩
      simpa only [evaluateAtHom,timesYZero,Polynomial.eval₂_zero,zero_mul,add_zero] using zeroValue
    exact Pair.ext constantZero timesYZero

end Cryptopals.SEAQuotientZeroReflection59
