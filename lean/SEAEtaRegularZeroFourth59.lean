import SEAEtaRegularProgram59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! At dj=0 the regular program is exactly the corrected manual
reference formula with the j-j partial. This is a field identity, not
an analytic limiting argument or a chosen square-root convention. -/
namespace Cryptopals.SEAEtaRegularZeroFourth59

open MvPolynomial
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAEtaRationalPolynomial59
open SEAEtaRationalDirection59 SEAEtaRegularProgram59

variable {A F : Type*} [CommRing A] [Field F]

theorem zero_difference (c : A →+* F) (x y : F) (P : MvPolynomial (Fin 2) A) (s : Nat)
    (zero : value (evaluation c x y) (dj P)=0) : value (evaluation c x y) (h P s)=0 := by
  rw [value_h,zero]
  simp only [SEAEtaRegularFourth59.difference,mul_zero,zero_div]

theorem zero_coordinate_sum (c : A →+* F) (x y : F) (P : MvPolynomial (Fin 2) A) (ell s : Nat)
    (zero : value (evaluation c x y) (dj P)=0) : value (evaluation c x y) (coordinateSum P ell s)=0 := by
  simp only [coordinateSum,value_div,value_mul,value_neg,value_natural,zero_difference c x y P s zero,
    mul_zero,zero_div]

theorem zero_fourth [NeZero (2:F)] [NeZero (3:F)]
    (c : A →+* F) (x y : F) (P : MvPolynomial (Fin 2) A) (ell s : Nat)
    (yNZ : y≠0) (fourNZ : value (evaluation c x y) four≠0) (sNZ : (s:F)≠0)
    (dgNZ : value (evaluation c x y) (dg P)≠0) (zero : value (evaluation c x y) (dj P)=0) :
    value (evaluation c x y) (fourth P ell s)=
      (value (evaluation c x y) four+
        12*(12*value (evaluation c x y) (partialAt lift P eta j 0 2)*(-y)^2/
          ((s:F)*value (evaluation c x y) (dg P))))/(ell:F)^2 := by
  obtain ⟨_,jValue⟩ := argument_values c x y
  have ejZero : value (evaluation c x y) (partialAt lift P eta j 0 1)=0 := by
    have product : y*value (evaluation c x y) (partialAt lift P eta j 0 1)=0 := by
      simpa only [dj,value_mul,jValue] using zero
    exact (mul_eq_zero.mp product).resolve_left yNZ
  have etaDotZero : value (evaluation c x y) (etaDot P s)=0 := by
    simp only [etaDot,value_mul,value_div,value_neg,value_natural,zero_difference c x y P s zero,mul_zero,zero_mul]
  have djDotValue : value (evaluation c x y) (djDot P s)=
      y*((-y)*value (evaluation c x y) (partialAt lift P eta j 0 2)) := by
    simp only [djDot,value_add,value_mul,value_neg,jValue,ejZero,etaDotZero,mul_zero,zero_mul,add_zero,zero_add]
  rw [value_fourth,zero,djDotValue]
  apply SEAEtaRegularFourth59.fourth_at_zero_j_partial
    (value (evaluation c x y) four) (value (evaluation c x y) four) (s:F)
    (value (evaluation c x y) (dg P)) (value (evaluation c x y) (dgDot P s)) y (-y)
    (value (evaluation c x y) (partialAt lift P eta j 0 2)) (ell:F) fourNZ sNZ dgNZ
  field_simp [fourNZ]

end Cryptopals.SEAEtaRegularZeroFourth59
