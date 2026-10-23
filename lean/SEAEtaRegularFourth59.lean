import Mathlib.Tactic

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! A fourth-weight target expression regular at dj=0. Its denominators
are source E4, dg, the level and small integers; it never divides by dj,
the E2 difference or source E6. The Serre-corrected derivative removes E2. -/
namespace Cryptopals.SEAEtaRegularFourth59

variable {F : Type*} [Field F]

def difference (four six s dg dj : F) : F := -12*six*dj/(s*four*dg)

def serreDifference (four six s dg dj dgDot djDot : F) : F :=
  -12/s*((-four/2+six^2/(3*four^2))*dj/dg+
    six/four*(djDot*dg-dj*dgDot)/dg^2)

def fourth (four six s dg dj dgDot djDot level : F) : F :=
  (four+difference four six s dg dj^2+12*serreDifference four six s dg dj dgDot djDot)/level^2

private theorem twelve_nonzero [NeZero (2:F)] [NeZero (3:F)] : (12:F)≠0 := by
  convert mul_ne_zero (pow_ne_zero 2 (NeZero.ne (2:F))) (NeZero.ne (3:F)) using 1
  norm_num

theorem difference_of_weighted_identity (four six s dg dj h : F)
    (fourNZ : four≠0) (sNZ : s≠0) (dgNZ : dg≠0)
    (identity : s*four*dg*h = -12*six*dj) : h=difference four six s dg dj := by
  apply (eq_div_iff (mul_ne_zero (mul_ne_zero sNZ fourNZ) dgNZ)).mpr
  linear_combination identity

theorem difference_nonzero [NeZero (2:F)] [NeZero (3:F)] (four six s dg dj : F)
    (fourNZ : four≠0) (sixNZ : six≠0) (sNZ : s≠0) (dgNZ : dg≠0) (djNZ : dj≠0) :
    difference four six s dg dj≠0 :=
  div_ne_zero (mul_ne_zero (mul_ne_zero (neg_ne_zero.mpr twelve_nonzero) sixNZ) djNZ)
    (mul_ne_zero (mul_ne_zero sNZ fourNZ) dgNZ)

theorem generic_e0_rewritten [NeZero (2:F)] [NeZero (3:F)] (four six s dg dj : F)
    (fourNZ : four≠0) (sixNZ : six≠0) (sNZ : s≠0) (dgNZ : dg≠0) (djNZ : dj≠0) :
    six/(four*difference four six s dg dj) = -s*dg/(12*dj) := by
  unfold difference
  field_simp [fourNZ,sixNZ,sNZ,dgNZ,djNZ,twelve_nonzero (F := F)]

theorem generic_fourth_eq_regular [NeZero (2:F)] [NeZero (3:F)]
    (four six s dg dj dgDot djDot level : F)
    (fourNZ : four≠0) (sixNZ : six≠0) (sNZ : s≠0) (dgNZ : dg≠0) (djNZ : dj≠0) :
    let h := difference four six s dg dj
    let e0 := six/(four*h)
    let e0Dot := (-s*dgDot/12-e0*djDot)/dj
    (four-h*(12*e0Dot/e0+6*four^2/six-4*six/four)+h^2)/level^2=
      fourth four six s dg dj dgDot djDot level := by
  dsimp only
  rw [generic_e0_rewritten four six s dg dj fourNZ sixNZ sNZ dgNZ djNZ]
  unfold fourth
  congr 1
  unfold difference serreDifference
  field_simp [fourNZ,sixNZ,sNZ,dgNZ,djNZ,twelve_nonzero (F := F),
    NeZero.ne (2:F),NeZero.ne (3:F)]
  ring

theorem serre_difference_of_weighted_derivative [NeZero (2:F)] [NeZero (3:F)]
    (two four six s dg dj dgDot djDot h hDot : F)
    (fourNZ : four≠0) (sNZ : s≠0) (dgNZ : dg≠0)
    (identity : s*four*dg*h = -12*six*dj)
    (derivative : s*((((two*four-six)/3)*dg+four*dgDot)*h+four*dg*hDot)=
      -12*((two*six-four^2)/2*dj+six*djDot)) :
    hDot-two*h/6=serreDifference four six s dg dj dgDot djDot := by
  have hEq := difference_of_weighted_identity four six s dg dj h fourNZ sNZ dgNZ identity
  rw [hEq] at derivative ⊢
  have sixNZ : (6:F)≠0 := by
    convert mul_ne_zero (NeZero.ne (2:F)) (NeZero.ne (3:F)) using 1
    norm_num
  have expected : s*((((two*four-six)/3)*dg+four*dgDot)*difference four six s dg dj+
      four*dg*(two*difference four six s dg dj/6+serreDifference four six s dg dj dgDot djDot))=
      -12*((two*six-four^2)/2*dj+six*djDot) := by
    unfold difference serreDifference
    field_simp [fourNZ,sNZ,dgNZ,sixNZ,NeZero.ne (2:F),NeZero.ne (3:F)]
    ring
  have solved : hDot=two*difference four six s dg dj/6+serreDifference four six s dg dj dgDot djDot := by
    apply mul_left_cancel₀ (mul_ne_zero (mul_ne_zero sNZ fourNZ) dgNZ)
    linear_combination derivative-expected
  rw [solved]
  ring

theorem fourth_from_ramanujan [NeZero (2:F)] [NeZero (3:F)]
    (two four target2 target4 hDot level : F) (levelNZ : level≠0) :
    (hDot=(two^2-four)/12-(target2^2-target4)/(12*level^2)) →
    (four+(two-target2/level)^2+12*(hDot-two*(two-target2/level)/6))/level^2=target4/level^4 := by
  intro ramanujan
  rw [ramanujan]
  have sixNZ : (6:F)≠0 := by
    convert mul_ne_zero (NeZero.ne (2:F)) (NeZero.ne (3:F)) using 1
    norm_num
  field_simp [levelNZ,twelve_nonzero (F := F),sixNZ]
  ring

theorem fourth_at_zero_j_partial [NeZero (2:F)] [NeZero (3:F)]
    (four six s dg dgDot j jDot yy level : F)
    (fourNZ : four≠0) (sNZ : s≠0) (dgNZ : dg≠0)
    (jDerivative : jDot = -j*six/four) :
    fourth four six s dg 0 dgDot (j*(jDot*yy)) level =
      (four+12*(12*yy*jDot^2/(s*dg)))/level^2 := by
  unfold fourth difference serreDifference
  simp only [mul_zero,zero_div,zero_pow (by decide : 2≠0),add_zero]
  rw [jDerivative]
  congr 1
  field_simp [fourNZ,sNZ,dgNZ]
  ring

theorem difference_scale (q four six s dg dj : F) (qNZ : q≠0)
    (fourNZ : four≠0) (sNZ : s≠0) (dgNZ : dg≠0) :
    difference (q^2*four) (q^3*six) s dg dj=q*difference four six s dg dj := by
  unfold difference
  field_simp [qNZ,fourNZ,sNZ,dgNZ]

theorem serre_difference_scale (q four six s dg dj dgDot djDot : F) (qNZ : q≠0)
    (fourNZ : four≠0) (sNZ : s≠0) (dgNZ : dg≠0) :
    serreDifference (q^2*four) (q^3*six) s dg dj (q*dgDot) (q*djDot)=
      q^2*serreDifference four six s dg dj dgDot djDot := by
  unfold serreDifference
  field_simp [qNZ,fourNZ,sNZ,dgNZ]

theorem fourth_scale (q four six s dg dj dgDot djDot level : F) (qNZ : q≠0)
    (fourNZ : four≠0) (sNZ : s≠0) (dgNZ : dg≠0) :
    fourth (q^2*four) (q^3*six) s dg dj (q*dgDot) (q*djDot) level=
      q^2*fourth four six s dg dj dgDot djDot level := by
  unfold fourth
  rw [difference_scale q four six s dg dj qNZ fourNZ sNZ dgNZ,
    serre_difference_scale q four six s dg dj dgDot djDot qNZ fourNZ sNZ dgNZ]
  ring

end Cryptopals.SEAEtaRegularFourth59
