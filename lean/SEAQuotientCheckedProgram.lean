import SEAQuotientTargetSemantics
import SEAProgramCheckedRing
import SEAPartialCommutation

set_option autoImplicit false
set_option Elab.async false

/-! Concrete quotient division certificates discharge the checked
shared-register contract. This retains the actual sparse partials and
manual extended-Euclid guard; a totalized output formula alone is not used
as evidence that intermediate divisors were units. -/
namespace Cryptopals.SEAQuotientCheckedProgram

open SEAQuotientTargetWork SEAQuotientTargetSemantics SEAProgramCheckedRing
open SchoofCanonicalCoefficients SchoofModularProductWork

noncomputable def nativePolynomial (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (input : List (List Int)) :=
  SEAElkiesPartialSemantics.polynomial (Int.castRingHom (Value p initial)) (SEAElkiesPartialLayout.cells 0 input)

theorem mathematical_eq_ring (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (input : List (List Int)) :
    mathematical p initial input=ringArithmetic (RingHom.id (Value p initial)) (nativePolynomial p initial input) := by
  unfold mathematical ringArithmetic
  congr 1
  funext x y dx dy
  rw [SEAPartialCommutation.mixed_agreement]
  rfl

theorem ring_map {A Q : Type} [CommRing A] [CommRing Q] (coefficients : A→+*Q)
    (polynomial : MvPolynomial (Fin 2) A) :
    ringArithmetic coefficients polynomial=ringArithmetic (RingHom.id Q) (MvPolynomial.map coefficients polynomial) := by
  unfold ringArithmetic
  congr 1
  funext x y dx dy
  rw [SEAPartialCommutation.iterated_map,SEAPartialCommutation.iterated_map,MvPolynomial.eval₂_eq_eval_map]
  rfl

theorem division_unit (host : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (x y : {value : List Int // Valid p initial.length value})
    (state : {state : Cache // Invariant p initial state}) (answer : {value : List Int // Valid p initial.length value})
    (returned : ((arithmetic host p height within initial canonical positive bits columns input bounded).binary .div x y state).value=some answer) :
    IsUnit (decode p initial y.val) := by
  have projected := SEAProgramSeal.returned_projection _ _ _ _
    ((raw_bounded host p height within initial canonical positive bits columns input bounded).binary .div x y) state answer returned
  change (SEAQuotientDivisionWork.step host p initial x.val y.val canonical positive y.property.1 state.val).value=some answer.val at projected
  obtain ⟨inverse,found,_,_⟩ := SEAQuotientDivisionWork.returned_product host p initial x.val y.val canonical positive
    y.property.1 state.val answer.val projected
  have certificate := SEAQuotientInverseAgreement.certificate_in_quotient p initial y.val inverse
    (SEAQuotientInverseWork.returned_certificate host p initial y.val canonical positive y.property.1 state.val inverse found)
  exact isUnit_iff_exists_inv.mpr ⟨decode p initial inverse,certificate⟩

theorem unused_unary_rejected (host : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (operation : SEAProgramWork.Unary) (unused : operation=.inverse ∨ operation=.guard)
    (x : {value : List Int // Valid p initial.length value})
    (state : {state : Cache // Invariant p initial state}) (answer : {value : List Int // Valid p initial.length value})
    (returned : ((arithmetic host p height within initial canonical positive bits columns input bounded).unary operation x state).value=some answer) :
    False := by
  have projected := SEAProgramSeal.returned_projection _ _ _ _
    ((raw_bounded host p height within initial canonical positive bits columns input bounded).unary operation x) state answer returned
  rcases unused with same | same <;> subst operation <;> cases projected

theorem checked_meaning {A R : Type} [CommRing A] [CommRing R]
    (host : Bool) (p height : Nat) [Fact (Nat.Prime p)] (within : p<2^height)
    (initial : List Int) (canonical : Canonical p initial) (positive : 0 < initial.length)
    (bits columns : Nat) (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (coefficients : A→+*R) (evaluate : R→+*Value p initial) (polynomial : MvPolynomial (Fin 2) A)
    (samePolynomial : MvPolynomial.map (evaluate.comp coefficients) polynomial=nativePolynomial p initial input) :
    SEAProgramCheckedSemantics.Meaning
      (arithmetic host p height within initial canonical positive bits columns input bounded)
      (SEAGenericTargetProgram.pureArithmetic (SEAElkiesProposalProgram59.expressionArithmetic coefficients polynomial))
      evaluate (fun value => decode p initial value.val) := by
  have meaning := SEAProgramDomain.sealed_meaning _ _ _ _
    (raw_bounded host p height within initial canonical positive bits columns input bounded) _ _
    (raw_meaning host p height within initial canonical positive bits columns input bounded)
  rw [mathematical_eq_ring] at meaning
  have mapped := ring_map (evaluate.comp coefficients) polynomial
  rw [samePolynomial] at mapped
  rw [←mapped] at meaning
  exact SEAProgramCheckedRing.checked_meaning _ coefficients evaluate polynomial _ meaning
    (division_unit host p height within initial canonical positive bits columns input bounded)
    (unused_unary_rejected host p height within initial canonical positive bits columns input bounded .inverse (Or.inl rfl))
    (unused_unary_rejected host p height within initial canonical positive bits columns input bounded .guard (Or.inr rfl))

end Cryptopals.SEAQuotientCheckedProgram
