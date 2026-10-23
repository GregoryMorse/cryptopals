import SEAElkiesKernelIdentification
import TauCeti.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.ZSMul
import TauCeti.AlgebraicGeometry.EllipticCurve.DivisionPolynomial.Eval

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Actual affine scalar coordinates, including nonvanishing of their
division-polynomial denominator. This converts subgroup closure to a
polynomial identity suitable for specialization without point variables. -/
namespace Cryptopals.SEAScalarCoordinates59

open Polynomial WeierstrassCurve WeierstrassCurve.Affine

variable {F : Type*} [Field F] [DecidableEq F]

theorem nonzero_multiple_coordinates (W : WeierstrassCurve F)
    (P : W.toAffine.Point) (n : ℕ) (nonzero : P≠0) (multipleNonzero : n • P≠0) :
    (W.ΨSq (n:Int)).eval (Point.xCoord P)≠0 ∧
      Point.xCoord (n • P)*(W.ΨSq (n:Int)).eval (Point.xCoord P)=
        (W.Φ (n:Int)).eval (Point.xCoord P) := by
  cases P with
  | zero => exact (nonzero rfl).elim
  | some x y h =>
    have psiNZ : (W.ψ (n:Int)).evalEval x y≠0 := by
      intro zero
      apply multipleNonzero
      have killed := WeierstrassCurve.zsmul_eq_zero_of_evalEval_ψ_eq_zero W h (n:Int) zero
      have affineKilled := (WeierstrassCurve.zsmul_fromAffine_eq_zero_iff_zsmul_eq_zero).mp killed
      simpa only [natCast_zsmul] using affineKilled
    have square : (W.ψ (n:Int)).evalEval x y^2=(W.ΨSq (n:Int)).eval x := by
      rw [WeierstrassCurve.evalEval_ψ_eq_evalEval_Ψ W h.1,
        WeierstrassCurve.evalEval_Ψ_sq_eq_eval_ΨSq W h.1]
    have denominatorNZ : (W.ΨSq (n:Int)).eval x≠0 := by
      rw [← square]
      exact pow_ne_zero 2 psiNZ
    have zNZ : (W.smulEval x y (n:Int)) (2:Fin 3)≠0 := psiNZ
    have liftSmooth : W.toJacobian.NonsingularLift ⟦W.smulEval x y (n:Int)⟧ :=
      (Jacobian.nonsingularLift_iff _).mpr (WeierstrassCurve.nonsingular_smulEval W h (n:Int))
    have pointEquality :
        (n:Int) • Jacobian.Point.fromAffine (Point.some x y h) =
          (⟨liftSmooth⟩ : W.toJacobian.Point) :=
      Jacobian.Point.ext_iff.mpr (WeierstrassCurve.zsmul_point_eq_smulEval W h (n:Int))
    have affineEquality := congrArg (Jacobian.Point.toAffineAddEquiv W) pointEquality
    rw [map_zsmul, ← Jacobian.Point.toAffineAddEquiv_symm_apply,
      AddEquiv.apply_symm_apply, natCast_zsmul] at affineEquality
    change n • Point.some x y h = Jacobian.Point.toAffineLift
      (⟨liftSmooth⟩ : W.toJacobian.Point) at affineEquality
    rw [Jacobian.Point.toAffineLift_of_Z_ne_zero zNZ] at affineEquality
    have coordinate := congrArg Point.xCoord affineEquality
    change Point.xCoord (n • Point.some x y h)=
      (W.φ (n:Int)).evalEval x y/((W.ψ (n:Int)).evalEval x y)^2 at coordinate
    rw [square, WeierstrassCurve.evalEval_φ_eq_eval_Φ W h.1] at coordinate
    exact ⟨denominatorNZ, (eq_div_iff denominatorNZ).mp coordinate⟩

end Cryptopals.SEAScalarCoordinates59
