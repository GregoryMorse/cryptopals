import SEAElkiesProposalGuards59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! Transport the complete accepted native guard domain along the same
rational coordinate scale used for the canonical j-model. -/
namespace Cryptopals.SEAElkiesGuardScale59

open SEAElkiesProposalProgram59 SEAElkiesProposalScale59 SEAElkiesProposalGuards59

variable {A F : Type*} [CommRing A] [Field F]

theorem native_prefix_scale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (q a b g : F) (qNZ : q ≠ 0) :
    let E := stages (fieldArithmetic coefficients P) ell s a b g
    let Q := stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g
    Q.e4=q^2*E.e4 ∧ Q.e6=q^3*E.e6 ∧ Q.delta=q^6*E.delta ∧ Q.j=E.j ∧
      Q.dg=E.dg ∧ Q.dj=E.dj ∧ Q.e2=q*E.e2 ∧ Q.e0=E.e0 := by
  let E := stages (fieldArithmetic coefficients P) ell s a b g
  let Q := stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g
  have four : Q.e4=q^2*E.e4 := by change -(q^2*a)/3=q^2*(-a/3); ring
  have six : Q.e6=q^3*E.e6 := by change -(q^3*b)/2=q^3*(-b/2); ring
  have discriminant : Q.delta=q^6*E.delta := source_delta_scale q a b
  have invariant : Q.j=E.j := by
    change Q.e4^3/Q.delta=E.e4^3/E.delta
    rw [four, discriminant, mul_pow, ← pow_mul, show 2*3=6 from rfl,
      mul_div_mul_left _ _ (pow_ne_zero 6 qNZ)]
  have dx : Q.dg=E.dg := by
    change g*(fieldArithmetic coefficients P).modularPartial g Q.j 1 0 =
      g*(fieldArithmetic coefficients P).modularPartial g E.j 1 0
    rw [invariant]
  have dy : Q.dj=E.dj := by
    change Q.j*(fieldArithmetic coefficients P).modularPartial g Q.j 0 1 =
      E.j*(fieldArithmetic coefficients P).modularPartial g E.j 0 1
    rw [invariant]
  have difference : Q.e2=q*E.e2 := by
    change etaDifference Q.e4 Q.e6 (s:F) Q.dg Q.dj=q*etaDifference E.e4 E.e6 (s:F) E.dg E.dj
    rw [four, six, dx, dy, eta_difference_scale _ _ _ _ _ _ qNZ]
  have ratioEq : Q.e0=E.e0 := by
    change ratio Q.e4 Q.e6 Q.e2=ratio E.e4 E.e6 E.e2
    rw [four, six, difference, ratio_scale _ _ _ _ qNZ]
  exact ⟨four, six, discriminant, invariant, dx, dy, difference, ratioEq⟩

theorem native_guards_unscale (coefficients : A →+* F) (P : MvPolynomial (Fin 2) A)
    (ell s : ℕ) (q a b g : F) (qNZ : q ≠ 0) (threeNZ : (3:F)≠0) (ellNZ : (ell:F)≠0)
    (accepted : Guards (stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g) g) :
    Guards (stages (fieldArithmetic coefficients P) ell s a b g) g := by
  let E := stages (fieldArithmetic coefficients P) ell s a b g
  let Q := stages (fieldArithmetic coefficients P) ell s (q^2*a) (q^3*b) g
  obtain ⟨four, six, _, _, dx, dy, difference, ratioEq⟩ :=
    native_prefix_scale coefficients P ell s q a b g qNZ
  have targetFour := stage_fourth_scale coefficients P ell s q a b g qNZ threeNZ ellNZ
  have targetJ := stage_target_j_scale coefficients P ell s q a b g qNZ threeNZ ellNZ
  have targetDelta := stage_target_delta_scale coefficients P ell s q a b g
  have dual : Q.dualY=E.dualY := by
    change (fieldArithmetic coefficients P).modularPartial Q.f Q.jL 0 1 =
      (fieldArithmetic coefficients P).modularPartial E.f E.jL 0 1
    rw [targetJ]
    rfl
  have e4NZ := accepted.four
  have e6NZ := accepted.six
  have dgNZ := accepted.dg
  have djNZ := accepted.dj
  have differenceNZ := accepted.difference
  have ratioNZ := accepted.ratio
  have targetFourNZ := accepted.targetFour
  have targetJNZ := accepted.targetJ
  have targetDeltaNZ := accepted.targetDelta
  have dualNZ := accepted.dual
  rw [four] at e4NZ
  rw [six] at e6NZ
  rw [dx] at dgNZ
  rw [dy] at djNZ
  rw [difference] at differenceNZ
  rw [ratioEq] at ratioNZ
  rw [targetFour] at targetFourNZ
  rw [targetJ] at targetJNZ
  rw [targetDelta] at targetDeltaNZ
  rw [dual] at dualNZ
  exact ⟨(mul_ne_zero_iff.mp e4NZ).2, (mul_ne_zero_iff.mp e6NZ).2, dgNZ, djNZ,
    (mul_ne_zero_iff.mp differenceNZ).2, ratioNZ, (mul_ne_zero_iff.mp targetFourNZ).2,
    targetJNZ, (mul_ne_zero_iff.mp targetDeltaNZ).2, dualNZ, accepted.etaRoot⟩

end Cryptopals.SEAElkiesGuardScale59
