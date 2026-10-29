import SEAEtaRegularZeroFourth59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Exceptional target mathematics, including the special j values.
The square-root relation determines the discriminant and all sixth-weight
sign choices. The normalized-domain fourth weight is connected separately
to the established regular paper expression. -/
namespace Cryptopals.SEAClassicExceptionalAlgebra

variable {F : Type*} [Field F]

def fourth (four jDot partialJJ s dg level : F) : F :=
  (four+12*(12*partialJJ*jDot^2/(s*dg)))/level^2

theorem fourth_scale (scale four jDot partialJJ s dg level : F) :
    fourth (scale^2*four) (scale*jDot) partialJJ s dg level=
      scale^2*fourth four jDot partialJJ s dg level := by
  unfold fourth
  simp only [div_eq_mul_inv,mul_pow]
  ring

def rootArgument (four delta : F) : F := (four^3/delta-1728)*delta
def targetA (level four : F) : F := -3*level^4*four
def targetB (level root : F) : F := 2*level^6*root

theorem root_argument_exact (four delta : F) (nonzero : delta≠0) :
    rootArgument four delta=four^3-1728*delta := by
  unfold rootArgument
  field_simp [nonzero]

theorem root_relation (four delta root : F) (nonzero : delta≠0)
    (square : root^2=rootArgument four delta) : four^3-root^2=1728*delta := by
  rw [square,root_argument_exact four delta nonzero]
  ring

theorem discriminant_core (level four delta root : F) (nonzero : delta≠0)
    (square : root^2=rootArgument four delta) :
    4*(targetA level four)^3+27*(targetB level root)^2 = -108*1728*level^12*delta := by
  unfold targetA targetB
  simp only [mul_pow]
  rw [square,root_argument_exact four delta nonzero]
  ring

theorem target_discriminant (level four delta root : F) (nonzero : delta≠0)
    (square : root^2=rootArgument four delta) :
    -16*(4*(targetA level four)^3+27*(targetB level root)^2)=(1728:F)^2*level^12*delta := by
  rw [discriminant_core level four delta root nonzero square]
  ring

private theorem nonzero108 [NeZero (2:F)] [NeZero (3:F)] : (108:F)≠0 := by
  convert mul_ne_zero (pow_ne_zero 2 (NeZero.ne (2:F))) (pow_ne_zero 3 (NeZero.ne (3:F))) using 1
  norm_num

private theorem nonzero1728 [NeZero (2:F)] [NeZero (3:F)] : (1728:F)≠0 := by
  convert mul_ne_zero (pow_ne_zero 6 (NeZero.ne (2:F))) (pow_ne_zero 3 (NeZero.ne (3:F))) using 1
  norm_num

theorem target_nonsingular [NeZero (2:F)] [NeZero (3:F)] (level four delta root : F)
    (levelNZ : level≠0) (deltaNZ : delta≠0) (square : root^2=rootArgument four delta) :
    4*(targetA level four)^3+27*(targetB level root)^2≠0 := by
  rw [discriminant_core level four delta root deltaNZ square]
  exact mul_ne_zero (mul_ne_zero (mul_ne_zero (neg_ne_zero.mpr nonzero108) nonzero1728)
    (pow_ne_zero 12 levelNZ)) deltaNZ

theorem target_j [NeZero (2:F)] [NeZero (3:F)] (level four delta root : F)
    (levelNZ : level≠0) (deltaNZ : delta≠0) (square : root^2=rootArgument four delta) :
    1728*(4*(targetA level four)^3)/(4*(targetA level four)^3+27*(targetB level root)^2)=four^3/delta := by
  rw [discriminant_core level four delta root deltaNZ square]
  unfold targetA
  field_simp [levelNZ,deltaNZ,nonzero108 (F:=F),nonzero1728 (F:=F)]
  ring

theorem root_signs_complete (argument root other : F) (rootSquare : root^2=argument)
    (otherSquare : other^2=argument) : other=root ∨ other= -root :=
  (sq_eq_sq_iff_eq_or_eq_neg).mp (otherSquare.trans rootSquare.symm)

theorem weighted_signs_complete (level argument root coefficient : F) (rootSquare : root^2=argument)
    (coefficientSquare : coefficient^2=4*level^12*argument) :
    coefficient=targetB level root ∨ coefficient= -(targetB level root) := by
  have targetSquare : (targetB level root)^2=4*level^12*argument := by
    unfold targetB
    simp only [mul_pow]
    rw [rootSquare]
    ring
  exact root_signs_complete _ _ _ targetSquare coefficientSquare

theorem signs_collide_iff [NeZero (2:F)] (level root : F) (levelNZ : level≠0) :
    targetB level root= -(targetB level root) ↔ root=0 := by
  constructor
  · intro same
    have doubled : (2:F)*targetB level root=0 := by linear_combination same
    have coefficientZero := (mul_eq_zero.mp doubled).resolve_left (NeZero.ne (2:F))
    unfold targetB at coefficientZero
    exact (mul_eq_zero.mp coefficientZero).resolve_left (mul_ne_zero (NeZero.ne (2:F)) (pow_ne_zero 6 levelNZ))
  · intro zero
    simp only [zero,targetB,mul_zero,neg_zero]

theorem normalized_fourth_to_paper {A : Type*} [CommRing A] [NeZero (2:F)] [NeZero (3:F)]
    (coefficients : A →+* F) (x y scale : F) (P : MvPolynomial (Fin 2) A) (ell s : Nat)
    (yNZ : y≠0)
    (fourNZ : SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y) SEAEtaRegularProgram59.four≠0)
    (sNZ : (s:F)≠0)
    (dgNZ : SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y) (SEAEtaRegularProgram59.dg P)≠0)
    (djZero : SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y) (SEAEtaRegularProgram59.dj P)=0) :
    fourth
      (scale^2*SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y) SEAEtaRegularProgram59.four)
      (scale*(-y))
      (SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y)
        (SEAEtaRationalPolynomial59.partialAt SEAEtaRationalDirection59.lift P SEAEtaRationalDirection59.eta SEAEtaRationalDirection59.j 0 2))
      (s:F) (SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y) (SEAEtaRegularProgram59.dg P)) (ell:F)=
      scale^2*SEAEtaRationalExpression59.value (SEAEtaRationalDirection59.evaluation coefficients x y) (SEAEtaRegularProgram59.fourth P ell s) := by
  rw [fourth_scale]
  rw [SEAEtaRegularZeroFourth59.zero_fourth coefficients x y P ell s yNZ fourNZ sNZ dgNZ djZero]
  rfl

end Cryptopals.SEAClassicExceptionalAlgebra
