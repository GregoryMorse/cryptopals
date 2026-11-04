import SEAFreshMembershipWork
import TauCeti.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.ZSMul
import TauCeti.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.Eval
import SchoofTraceCRT

set_option autoImplicit false
set_option Elab.async false

/-! The reached Boolean factor check supplies prime torsion at every
root point, also over extension fields. No supplied division transcript,
factor oracle or root-to-torsion callback appears in these statements. -/
namespace Cryptopals.SEAFreshMembershipMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SEAKernelGcdRawFinish

/- The existing short root bridge is stated in universe zero. Keep the
extension-field interface universe-polymorphic by using the same proved
universal scalar-coordinate/evaluation theory directly. -/
theorem integer_root_iff_torsion (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [DecidableEq K] (hom : ZMod p →+* K) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell : Nat) (odd : ell%2=1) (x y : K)
    (point : (QuadraticTwistCount.shortCurve (a : K) (b : K)).Nonsingular x y) :
    ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)).eval₂ hom x=0 ↔
      ell • WeierstrassCurve.Affine.Point.some x y point=0 := by
  have curveMap : (shortCurve (a : ZMod p) (b : ZMod p)).map hom=shortCurve (a : K) (b : K) := by
    ext <;> simp [shortCurve]
  have mapped : ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)).map hom=
      (shortCurve (a : K) (b : K)).preΨ (ell : Int) := by
    rw [← WeierstrassCurve.map_preΨ,curveMap]
  rw [Polynomial.eval₂_eq_eval_map,mapped]
  let W := shortCurve (a : K) (b : K)
  have oddInt : ¬ Even (ell : Int) := by rintro ⟨m,equal⟩; omega
  have equation : W.toAffine.Equation x y := point.1
  constructor
  · intro root
    apply (WeierstrassCurve.zsmul_fromAffine_eq_zero_iff (E := W)).mp
    apply WeierstrassCurve.zsmul_eq_zero_of_evalEval_ψ_eq_zero W point (ell : Int)
    rw [WeierstrassCurve.evalEval_ψ_eq_evalEval_Ψ W equation,
      WeierstrassCurve.evalEval_Ψ_odd W (ell : Int) oddInt]
    exact root
  · intro killed
    have jacobian := (WeierstrassCurve.zsmul_fromAffine_eq_zero_iff (E := W)).mpr killed
    have vanished := WeierstrassCurve.evalEval_ψ_eq_zero_of_zsmul_eq_zero W point (ell : Int) jacobian
    rwa [WeierstrassCurve.evalEval_ψ_eq_evalEval_Ψ W equation,
      WeierstrassCurve.evalEval_Ψ_odd W (ell : Int) oddInt] at vanished

theorem accepted_factor_after_map (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (accepted : (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true)
    {K : Type*} [CommRing K] (hom : ZMod p →+* K) :
    (fromCoefficients (castCoefficients p (kernel low))).map hom ∣
      ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)).map hom := by
  obtain ⟨quotient,equation⟩ := ((SEAFreshMembershipWork.accepted_iff_division_factor csharp p a b ell low).mp accepted).2
  refine ⟨quotient.map hom,?_⟩
  rw [equation,Polynomial.map_mul]

theorem accepted_root_vanishes (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (accepted : (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true)
    {K : Type*} [CommRing K] (hom : ZMod p →+* K) (root : K)
    (kernelRoot : (fromCoefficients (castCoefficients p (kernel low))).eval₂ hom root=0) :
    ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int)).eval₂ hom root=0 := by
  obtain ⟨quotient,equation⟩ := ((SEAFreshMembershipWork.accepted_iff_division_factor csharp p a b ell low).mp accepted).2
  rw [equation,Polynomial.eval₂_mul,kernelRoot,zero_mul]

theorem accepted_root_annihilated (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (accepted : (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true)
    {K : Type*} [Field K] [DecidableEq K] (hom : ZMod p →+* K)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (point : (QuadraticTwistCount.shortCurve (a : K) (b : K)).Nonsingular x y)
    (kernelRoot : (fromCoefficients (castCoefficients p (kernel low))).eval₂ hom x=0) :
    ell • WeierstrassCurve.Affine.Point.some x y point=0 := by
  have ready := ((SEAFreshMembershipWork.accepted_iff_division_factor csharp p a b ell low).mp accepted).1
  have odd := (SEAMembershipHeaderWork.accepted_odd csharp p ell ready).2
  exact (integer_root_iff_torsion p hom a b ell odd x y point).mp
    (accepted_root_vanishes csharp p a b ell low accepted hom x kernelRoot)

theorem accepted_root_exact_order (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (low : List Int)
    (accepted : (SEAFreshMembershipWork.compute csharp p a b ell (some low)).result=some true)
    {K : Type*} [Field K] [DecidableEq K] (hom : ZMod p →+* K)
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic] (x y : K)
    (point : (QuadraticTwistCount.shortCurve (a : K) (b : K)).Nonsingular x y)
    (kernelRoot : (fromCoefficients (castCoefficients p (kernel low))).eval₂ hom x=0) :
    addOrderOf (WeierstrassCurve.Affine.Point.some x y point)=ell := by
  have ready := ((SEAFreshMembershipWork.accepted_iff_division_factor csharp p a b ell low).mp accepted).1
  have prime := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp ready).2.2.1
  exact SchoofTraceCRT.prime_torsion_exact_order ell prime _ (by intro zero; cases zero)
    (accepted_root_annihilated csharp p a b ell low accepted hom x y point kernelRoot)

end Cryptopals.SEAFreshMembershipMeaning
