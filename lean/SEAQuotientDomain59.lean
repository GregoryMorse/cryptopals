import SEAUnitCheckedExpression59
import Mathlib.RingTheory.AdjoinRoot

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! A quotient-ring unit check is an all-root denominator check.
The unit predicate is exactly a polynomial coprimality test, so the
manual extended Euclid operations can supply this acceptance domain. -/
namespace Cryptopals.SEAQuotientDomain59

open Polynomial SEAEtaRationalExpression59 SEAUnitCheckedExpression59

variable {A F K : Type*} [CommRing A] [Field F] [Field K]

theorem quotient_unit_iff_coprime (fiber divisor : F[X]) :
    IsUnit (AdjoinRoot.mk fiber divisor) ↔ IsCoprime fiber divisor := by
  constructor
  · intro unit
    obtain ⟨inverse,product⟩ := isUnit_iff_exists_inv.mp unit
    obtain ⟨inversePolynomial,encoded⟩ := AdjoinRoot.mk_surjective inverse
    have zero : AdjoinRoot.mk fiber (divisor*inversePolynomial-1)=0 := by
      rw [map_sub,map_mul,map_one,encoded,product,sub_self]
    obtain ⟨quotient,identity⟩ := AdjoinRoot.mk_eq_zero.mp zero
    refine ⟨-quotient,inversePolynomial,?_⟩
    linear_combination identity
  · rintro ⟨left,right,identity⟩
    have mapped := congrArg (AdjoinRoot.mk fiber) identity
    simp only [map_add,map_mul,map_one,AdjoinRoot.mk_self,mul_zero,zero_add] at mapped
    exact isUnit_iff_exists_inv.mpr ⟨AdjoinRoot.mk fiber right,by simpa only [mul_comm] using mapped⟩

noncomputable def quotientMap (f : A →+* F) (fiber : F[X]) (j : F) :
    A[X][X] →+* AdjoinRoot fiber :=
  (AdjoinRoot.mk fiber).comp (Polynomial.mapRingHom (Polynomial.eval₂RingHom f j))

theorem quotient_map_root (f : A →+* F) (g : F →+* K) (fiber : F[X])
    (j : F) (x : K) (root : fiber.eval₂ g x=0) :
    (AdjoinRoot.lift g x root).comp (quotientMap f fiber j)=
      Polynomial.eval₂RingHom (Polynomial.eval₂RingHom (g.comp f) (g j)) x := by
  have coefficient : g.comp (Polynomial.eval₂RingHom f j)=
      Polynomial.eval₂RingHom (g.comp f) (g j) := by
    apply RingHom.ext
    intro p
    exact Polynomial.hom_eval₂ p f g j
  apply RingHom.ext
  intro p
  simp only [RingHom.comp_apply,quotientMap,AdjoinRoot.lift_mk,Polynomial.coe_mapRingHom,
    Polynomial.eval₂_map,Polynomial.coe_eval₂RingHom]
  rw [coefficient]

theorem quotient_checked_guards (f : A →+* F) (g : F →+* K) (fiber : F[X])
    (j : F) (expression : Expression A[X][X]) (result : AdjoinRoot fiber)
    (accepted : checkedValue (quotientMap f fiber j) expression=some result)
    (x : K) (root : fiber.eval₂ g x=0) :
    Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom (g.comp f) (g j)) x) expression := by
  have sound := (checked_value_field (quotientMap f fiber j) (AdjoinRoot.lift g x root)
    expression result accepted).1
  rwa [quotient_map_root] at sound

theorem quotient_checked_value (f : A →+* F) (g : F →+* K) (fiber : F[X])
    (j : F) (expression : Expression A[X][X]) (result : AdjoinRoot fiber)
    (accepted : checkedValue (quotientMap f fiber j) expression=some result)
    (x : K) (root : fiber.eval₂ g x=0) :
    (AdjoinRoot.lift g x root) result=
      value (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom (g.comp f) (g j)) x) expression := by
  have sound := (checked_value_field (quotientMap f fiber j) (AdjoinRoot.lift g x root)
    expression result accepted).2
  rwa [quotient_map_root] at sound

end Cryptopals.SEAQuotientDomain59
