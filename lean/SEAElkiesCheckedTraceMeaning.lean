import SEAElkiesCheckedPointMeaning
import SEAElkiesCheckedGeometricPoint

set_option autoImplicit false
set_option Elab.async false

/-! End-to-end mathematical meaning of a returned checked eigenvalue.
The auxiliary prime and ellipticity come from executed guards; a geometric
point exists by the actual accepted monic degree. Executed membership
gives its exact order, and the actual retained recursive scan gives its
Frobenius eigenvalue. Thus the divisor is nonzero and the trace is the
actual curve-cardinality defect, without a proposed trace or point oracle. -/
namespace Cryptopals.SEAElkiesCheckedTraceMeaning

open QuadraticTwistCount

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
variable (value : Nat) (returned : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result=some (some value))

include returned

theorem accepted_trace :
    letI : Fact (Nat.Prime ell) := ⟨SEAElkiesCheckedMembership.auxiliary_prime csharp p a b ell kernel value returned⟩
    (value : ZMod ell)≠0 ∧ (SchoofGeneralFrobenius.actualTrace p a b : ZMod ell)=
      (value : ZMod ell)+(p : ZMod ell)/(value : ZMod ell) := by
  classical
  let _ : Fact (Nat.Prime ell) := ⟨SEAElkiesCheckedMembership.auxiliary_prime csharp p a b ell kernel value returned⟩
  let K := AlgebraicClosure (ZMod p)
  let _ : (shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic :=
    SEAElkiesCheckedMembership.curve_isElliptic csharp p a b ell kernel value returned
  let _ : (shortCurve (a : K) (b : K)).IsElliptic :=
    SEAElkiesCheckedGeometricPoint.extension_elliptic csharp p a b ell kernel value returned
  obtain ⟨x,y,onCurve,root⟩ := SEAElkiesCheckedGeometricPoint.exists_point csharp p a b ell kernel value returned (K := K)
  let point := WeierstrassCurve.Affine.Point.some x y onCurve
  have order := SEAElkiesCheckedMembership.root_exact_order csharp p a b ell kernel value returned
    (algebraMap (ZMod p) K) x y onCurve root
  have eigen := SEAElkiesCheckedPointMeaning.eigenvalue_at csharp p a b ell kernel value returned x y onCurve root
  have signed : SchoofFrobeniusPoint.shortCurveFrobenius a b p point=(value : Int) • point := by
    simpa only [natCast_zsmul] using eigen
  have characteristic := SchoofGeneralFrobenius.short_curve_characteristic p a b point
  have polynomial := SEAElkiesEigenvalue.eigenvalue_polynomial (SchoofFrobeniusPoint.shortCurveFrobenius a b p)
    point ell p (SchoofGeneralFrobenius.actualTrace p a b) value order signed characteristic
  have ready := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).1
  have distinct : (p : ZMod ell)≠0 := by
    intro zero
    exact ready.2.2.2 (Nat.mod_eq_zero_of_dvd ((CharP.cast_eq_zero_iff (ZMod ell) ell p).mp zero))
  have nonzero : (value : ZMod ell)≠0 := by
    intro zero
    simp only [Int.cast_natCast,zero,zero_pow (by decide : 2≠0),zero_add,mul_zero,sub_zero] at polynomial
    exact distinct polynomial
  refine ⟨nonzero,?_⟩
  simpa only [Int.cast_natCast] using SEAElkiesEigenvalue.short_curve_trace_from_signed_eigenvalue p ell a b point value order signed distinct

end Cryptopals.SEAElkiesCheckedTraceMeaning
