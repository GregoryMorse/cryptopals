import SEAClassicRawWork
import SEAHeightProgramSemantics

set_option autoImplicit false
set_option maxHeartbeats 1500000

/-! Successful raw source operations have their exact prime-field value.
Normalization erases in the field; integer powers and manual modular
powers represent the same power operation. Failed inverses are not
silently replaced by total field inversion in an executed program. -/
namespace Cryptopals.SEAClassicRawSemantics

open SEAClassicRawWork SEAHeightProgramSemantics

noncomputable def mathematical (p : Nat) (input : List (List Int)) : Operation → ZMod p → ZMod p → ZMod p
  | .constant n,_,_ => n
  | .neg,left,_ => -left
  | .add,left,right => left+right
  | .sub,left,right => left-right
  | .mul,left,right => left*right
  | .normalize,left,_ => left
  | .inverse,left,_ => left⁻¹
  | .integerPower exponent,left,_ | .modularPower exponent,left,_ => left^exponent
  | .quotientPower divisor,left,_ => left^(12/divisor)
  | .partialDerivative dx dy,left,right => SEAEtaSparsePartials59.evalAt
      (SEAElkiesPartialSemantics.mixed dx dy
        (SEAElkiesPartialSemantics.polynomial (Int.castRingHom (ZMod p)) (SEAElkiesPartialLayout.cells 0 input))) left right

theorem returned_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int))
    (op : Operation) (left right : Int) (state : Unit) (answer : Int)
    (returned : (execute csharp p input op left right state).value=some answer) :
    (answer : ZMod p)=mathematical p input op (left : ZMod p) (right : ZMod p) := by
  cases op with
  | constant n => cases Option.some.inj returned; rfl
  | neg => cases Option.some.inj returned; exact Int.cast_neg left
  | add => cases Option.some.inj returned; exact Int.cast_add left right
  | sub => cases Option.some.inj returned; exact Int.cast_sub left right
  | mul => cases Option.some.inj returned; exact Int.cast_mul left right
  | normalize =>
      cases Option.some.inj returned
      exact SEAFieldScalarWork.normalize_field csharp p (Fact.out : Nat.Prime p).pos left
  | inverse => exact SEAFieldInverseWork.returned_field_inverse csharp p left answer returned
  | integerPower exponent =>
      cases Option.some.inj returned
      change ((SEARawIntegerPowerWork.compute left exponent).value : ZMod p)=(left : ZMod p)^exponent
      rw [SEARawIntegerPowerWork.value_exact,Int.cast_pow]
  | modularPower exponent =>
      cases Option.some.inj returned
      exact SEAFieldPowerWork.compute_field csharp p (Fact.out : Nat.Prime p).pos left exponent
  | quotientPower divisor =>
      simp only [execute] at returned
      split at returned
      · contradiction
      · cases Option.some.inj returned
        exact SEAFieldPowerWork.compute_field csharp p (Fact.out : Nat.Prime p).pos left (12/divisor)
  | partialDerivative dx dy =>
      cases Option.some.inj returned
      exact SEAElkiesPartialWork.result_derivative false csharp p (Fact.out : Nat.Prime p).pos left right dx dy input

theorem meaning (csharp : Bool) (p bits rows columns : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    Meaning (arithmetic csharp p bits rows columns input) (mathematical p input) (fun value : Int => (value : ZMod p)) :=
  ⟨returned_value csharp p input⟩

theorem host_values (p : Nat) (positive : 0<p) (input : List (List Int)) (op : Operation)
    (left right : Int) (state : Unit) :
    (execute false p input op left right state).value=(execute true p input op left right state).value := by
  cases op with
  | constant _ | neg | add | sub | mul | integerPower _ => rfl
  | normalize => simp only [execute,SEAFieldScalarWork.normalization_host_agreement p positive]
  | inverse => simp only [execute,SEAFieldInverseWork.host_agreement]
  | modularPower exponent => simp only [execute,SEAFieldPowerWork.host_agreement p positive]
  | quotientPower divisor =>
      simp only [execute]
      split
      · rfl
      · simp only [SEAFieldPowerWork.host_agreement p positive]
  | partialDerivative dx dy =>
      exact congrArg some (SEAElkiesPartialWork.complete_route_agreement false false false true p positive left right dx dy input)

end Cryptopals.SEAClassicRawSemantics
