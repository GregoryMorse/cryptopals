import SEAEtaActualSixthTarget59

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! Ramanujan's E4 derivative on every actual cyclic quotient, with the
ordinary and Fricke level factors included. No target form is inverted. -/
namespace Cryptopals.SEAEtaTargetFourthDerivative59

open Complex UpperHalfPlane SEAEtaLogDerivative59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59 SEAEtaActualSixthTarget59

theorem target_e4_regular (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : Complex) (upper : z∈upperHalfPlaneSet) :
    DifferentiableAt Complex (targetE4 ell index) z := by
  have positive : (0 : Real)<ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    exact (DifferentiableAt.comp z (f := fun w : Complex => (ell : Complex)*w)
      (g := e4) (e4_regular _ (SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper))
      (by fun_prop)).const_mul _
  | some r =>
    exact DifferentiableAt.comp z (f := fun w : Complex => (w+r.val)/ell)
      (g := e4) (e4_regular _ (by simpa using div_pos upper positive)) (by fun_prop)

theorem target_e4_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : Complex) (upper : z∈upperHalfPlaneSet) :
    qDeriv (targetE4 ell index) z=
      (targetE2 ell index z*targetE4 ell index z-targetE6 ell index z)/(3*ell) := by
  have nonzero : (ell : Complex)≠0 := by exact_mod_cast NeZero.ne ell
  have positive : (0 : Real)<ell := by exact_mod_cast NeZero.pos ell
  cases index with
  | none =>
    have scaled := SEAEtaFricke.scaled_upper z ell (NeZero.pos ell) upper
    have regular : DifferentiableAt Complex (fun w : Complex => e4 ((ell : Complex)*w)) z :=
      DifferentiableAt.comp z (f := fun w : Complex => (ell : Complex)*w)
        (g := e4) (e4_regular _ scaled) (by fun_prop)
    have affine := q_deriv_affine e4 ell 0 z (e4_regular _ (by simpa using scaled))
    simp only [add_zero] at affine
    change (2*(Real.pi : Complex)*Complex.I)⁻¹*deriv
      (fun w => (ell : Complex)^4*e4 ((ell : Complex)*w)) z=_
    rw [(regular.hasDerivAt.const_mul ((ell : Complex)^4)).deriv]
    calc
      _ = (ell : Complex)^4*qDeriv (fun w => e4 ((ell : Complex)*w)) z := by
        unfold qDeriv
        ring
      _ = _ := by
        rw [affine,ramanujan_e4 _ scaled]
        dsimp only [targetE2,targetE4,targetE6]
        field_simp [nonzero]
  | some r =>
    have shifted : (z+r.val)/ell∈upperHalfPlaneSet := by simpa using div_pos upper positive
    have identity : ∀ w : Complex, (1/(ell : Complex))*w+r.val/ell=(w+(r.val : Complex))/ell := by
      intro w; ring
    have affine := q_deriv_affine e4 (1/(ell : Complex)) (r.val/ell) z
      (e4_regular _ (by simpa only [identity] using shifted))
    simp only [identity] at affine
    change qDeriv (fun w : Complex => e4 ((w+r.val)/ell)) z=_
    rw [affine,ramanujan_e4 _ shifted]
    dsimp only [targetE2,targetE4,targetE6]
    ring

theorem normalized_target_e4_q_derivative (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (z : Complex) (upper : z∈upperHalfPlaneSet) :
    qDeriv (fun w => targetE4 ell index w/(ell : Complex)^4) z=
      ((e2 z-difference ell index z)*(targetE4 ell index z/(ell : Complex)^4)-
        (ell : Complex)*(targetE6 ell index z/(ell : Complex)^6))/3 := by
  have nonzero : (ell : Complex)≠0 := by exact_mod_cast NeZero.ne ell
  unfold qDeriv
  rw [((target_e4_regular ell index z upper).hasDerivAt.div_const ((ell : Complex)^4)).deriv]
  have target := target_e4_q_derivative ell index z upper
  unfold qDeriv at target
  calc
    _ = ((2*(Real.pi : Complex)*Complex.I)⁻¹*deriv (targetE4 ell index) z)/(ell : Complex)^4 := by ring
    _ = _ := by
      rw [target]
      unfold difference
      field_simp [nonzero]
      ring

end Cryptopals.SEAEtaTargetFourthDerivative59
