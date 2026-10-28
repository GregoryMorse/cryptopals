import SEAElkiesPartialLayout
import SEAEtaSparsePartials59

set_option autoImplicit false

/-! Every derivative order of the actual unreduced integer coefficient
stream. The identity holds over arbitrary commutative rings, including
positive characteristic, quotient rings and tangent arithmetic. -/
namespace Cryptopals.SEAElkiesPartialSemantics

open MvPolynomial SEAElkiesPartialStream SEAEtaSparsePartials59

variable {R : Type*} [CommRing R]

noncomputable def mixed (dx dy : Nat) (P : MvPolynomial (Fin 2) R) : MvPolynomial (Fin 2) R :=
  (pderiv 1)^[dy] ((pderiv 0)^[dx] P)

noncomputable def polynomial (f : Int →+* R) : List Cell → MvPolynomial (Fin 2) R
  | [] => 0
  | cell::rest => term (f cell.coefficient) cell.i cell.j+polynomial f rest

theorem iterate_add (i : Fin 2) (count : Nat) (P Q : MvPolynomial (Fin 2) R) :
    (pderiv i)^[count] (P+Q)=(pderiv i)^[count] P+(pderiv i)^[count] Q := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [Function.iterate_succ_apply',ih,map_add]

theorem iterate_zero (i : Fin 2) (count : Nat) : (pderiv i)^[count] (0 : MvPolynomial (Fin 2) R)=0 := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [Function.iterate_succ_apply',ih,map_zero]

theorem mixed_add (dx dy : Nat) (P Q : MvPolynomial (Fin 2) R) :
    mixed dx dy (P+Q)=mixed dx dy P+mixed dx dy Q := by
  unfold mixed
  rw [iterate_add,iterate_add]

theorem mixed_zero (dx dy : Nat) : mixed dx dy (0 : MvPolynomial (Fin 2) R)=0 := by
  unfold mixed
  rw [iterate_zero,iterate_zero]

theorem x_term (coefficient : R) (i j count : Nat) :
    (pderiv 0)^[count] (term coefficient i j)=term (coefficient*(i.descFactorial count : R)) (i-count) j := by
  induction count with
  | zero => simp only [Function.iterate_zero_apply,Nat.descFactorial_zero,Nat.cast_one,mul_one,Nat.sub_zero]
  | succ count ih =>
      rw [Function.iterate_succ_apply',ih,term_x_partial,Nat.descFactorial_succ,Nat.cast_mul]
      rw [show i-count-1=i-(count+1) by omega]
      congr 1
      ring

theorem y_term (coefficient : R) (i j count : Nat) :
    (pderiv 1)^[count] (term coefficient i j)=term (coefficient*(j.descFactorial count : R)) i (j-count) := by
  induction count with
  | zero => simp only [Function.iterate_zero_apply,Nat.descFactorial_zero,Nat.cast_one,mul_one,Nat.sub_zero]
  | succ count ih =>
      rw [Function.iterate_succ_apply',ih,term_y_partial,Nat.descFactorial_succ,Nat.cast_mul]
      rw [show j-count-1=j-(count+1) by omega]
      congr 1
      ring

theorem mixed_term (f : Int →+* R) (cell : Cell) (dx dy : Nat) :
    mixed dx dy (term (f cell.coefficient) cell.i cell.j)=
      term (f (SEAElkiesMonomialScale.value cell.coefficient cell.i cell.j dx dy)) (cell.i-dx) (cell.j-dy) := by
  rw [mixed,x_term,y_term]
  simp only [SEAElkiesMonomialScale.value,map_mul,map_natCast]

theorem eval_add (P Q : MvPolynomial (Fin 2) R) (x y : R) :
    evalAt (P+Q) x y=evalAt P x y+evalAt Q x y := map_add _ _ _

theorem term_meaning (f : Int →+* R) (cell : Cell) (dx dy : Nat) (x y : R) :
    evalAt (mixed dx dy (term (f cell.coefficient) cell.i cell.j)) x y=
      f (SEAElkiesMonomialScale.value cell.coefficient cell.i cell.j dx dy)*x^(cell.i-dx)*y^(cell.j-dy) := by
  rw [mixed_term,term_value]

theorem omitted_term_zero (f : Int →+* R) (config : Config) (cell : Cell) (x y : R)
    (omitted : ¬ Selected config cell) :
    f (SEAElkiesMonomialScale.value cell.coefficient cell.i cell.j config.dx config.dy)*
      x^(cell.i-config.dx)*y^(cell.j-config.dy)=0 := by
  by_cases hx : config.dx ≤ cell.i
  · by_cases hy : config.dy ≤ cell.j
    · have zero : cell.coefficient=0 := by
        by_contra nonzero
        exact omitted ⟨hx,hy,nonzero⟩
      rw [zero,SEAElkiesMonomialScale.zero_coefficient,map_zero,zero_mul,zero_mul]
    · rw [SEAElkiesMonomialScale.y_order_too_large _ _ _ _ _ (by omega),map_zero,zero_mul,zero_mul]
  · rw [SEAElkiesMonomialScale.x_order_too_large _ _ _ _ _ (by omega),map_zero,zero_mul,zero_mul]

noncomputable def sumMeaning (f : Int →+* R) (config : Config) (x y : R) : List Cell → R
  | [] => 0
  | cell::rest => if Selected config cell then
      f (SEAElkiesMonomialScale.value cell.coefficient cell.i cell.j config.dx config.dy)*
        x^(cell.i-config.dx)*y^(cell.j-config.dy)+sumMeaning f config x y rest
    else sumMeaning f config x y rest

theorem polynomial_meaning (f : Int →+* R) (config : Config) (x y : R) (cells : List Cell) :
    evalAt (mixed config.dx config.dy (polynomial f cells)) x y=sumMeaning f config x y cells := by
  induction cells with
  | nil => simp only [polynomial,mixed_zero,evalAt,map_zero,sumMeaning]
  | cons cell rest ih =>
      rw [polynomial,mixed_add,eval_add,term_meaning,ih,sumMeaning]
      by_cases selected : Selected config cell
      · rw [ite_eq_left selected]
      · rw [ite_eq_right selected,omitted_term_zero f config cell x y selected,zero_add]

theorem field_total (config : Config) (cells : List Cell) :
    total config cells=sumMeaning (Int.castRingHom (ZMod config.p)) config (config.x : ZMod config.p) (config.y : ZMod config.p) cells := by
  induction cells with
  | nil => rfl
  | cons cell rest ih => simp only [total,sumMeaning,ih,termMeaning,Int.coe_castRingHom]

theorem complete_stream_derivative (config : Config) (cells : List Cell) (positive : 0 < config.p) :
    ((run config cells 0).value : ZMod config.p)=
      evalAt (mixed config.dx config.dy (polynomial (Int.castRingHom (ZMod config.p)) cells))
        (config.x : ZMod config.p) (config.y : ZMod config.p) := by
  rw [value_field config cells positive]
  simp only [Int.cast_zero,zero_add]
  exact (field_total config cells).trans (polynomial_meaning _ config _ _ cells).symm

end Cryptopals.SEAElkiesPartialSemantics
