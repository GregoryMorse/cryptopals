import SEAProgramSemantics
import SEAUnitCheckedExpression59

set_option autoImplicit false
set_option Elab.async false

/-! Success of an executed shared-register program establishes checked
expression evaluation, not merely a value obtained by totalized inverse.
Primitive contracts are discharged by the concrete quotient arithmetic;
this composition retains all intermediate inverse guards. -/
namespace Cryptopals.SEAProgramCheckedSemantics

open SEAStateResult SEAProgramWork SEAProgramSemantics SEAEtaRationalExpression59 SEAUnitCheckedExpression59

structure Meaning {T S R Q : Type} [CommRing R] [CommRing Q]
    (ops : SEAProgramWork.Arithmetic T S) (expressionsOps : SEAProgramSemantics.Arithmetic (Expression R))
    (coefficients : R→+*Q) (decode : T→Q) : Prop where
  constant : ∀ n state value,(ops.constant n state).value=some value →
    checkedValue coefficients (expressionsOps.constant n)=some (decode value)
  unary : ∀ operation x expression state value,
    checkedValue coefficients expression=some (decode x) →
    (ops.unary operation x state).value=some value →
    checkedValue coefficients (expressionsOps.unary operation expression)=some (decode value)
  binary : ∀ operation x y left right state value,
    checkedValue coefficients left=some (decode x) → checkedValue coefficients right=some (decode y) →
    (ops.binary operation x y state).value=some value →
    checkedValue coefficients (expressionsOps.binary operation left right)=some (decode value)

theorem instruction_checked {T S R Q : Type} [CommRing R] [CommRing Q]
    (ops : SEAProgramWork.Arithmetic T S) (expressionsOps : SEAProgramSemantics.Arithmetic (Expression R))
    (coefficients : R→+*Q) (decode : T→Q) (meaning : Meaning ops expressionsOps coefficients decode)
    (env : Environment T) (expressions : Environment (Expression R))
    (valid : ∀ index,checkedValue coefficients (expressions index)=some (decode (env index)))
    (step : Instruction) (state : S) (answer : T)
    (returned : (instruction ops env step state).value=some answer) :
    checkedValue coefficients (evaluateInstruction expressionsOps expressions step)=some (decode answer) := by
  cases step with
  | constant n => exact meaning.constant n state answer returned
  | unary operation x => exact meaning.unary operation (env x) (expressions x) state answer (valid x) returned
  | binary operation x y =>
      exact meaning.binary operation (env x) (env y) (expressions x) (expressions y)
        state answer (valid x) (valid y) returned

theorem run_checked {T S R Q : Type} [CommRing R] [CommRing Q]
    (ops : SEAProgramWork.Arithmetic T S) (expressionsOps : SEAProgramSemantics.Arithmetic (Expression R))
    (coefficients : R→+*Q) (decode : T→Q) (meaning : Meaning ops expressionsOps coefficients decode)
    (code : List Instruction) (next : Nat) (env : Environment T) (expressions : Environment (Expression R))
    (valid : ∀ index,checkedValue coefficients (expressions index)=some (decode (env index)))
    (answer : Environment T) (state : S) (returned : (run ops code next env state).value=some answer) :
    ∀ index,checkedValue coefficients (evaluate expressionsOps code next expressions index)=some (decode (answer index)) := by
  induction code generalizing next env expressions answer state with
  | nil =>
      have same : env=answer := Option.some.inj returned
      subst answer
      exact valid
  | cons step rest ih =>
      obtain ⟨value,first,later⟩ := returned_bind _ _ state answer returned
      have checked := instruction_checked ops expressionsOps coefficients decode meaning env expressions valid step state value first
      let newEnv := Function.update env next value
      let newExpressions := Function.update expressions next (evaluateInstruction expressionsOps expressions step)
      have updated : ∀ index,checkedValue coefficients (newExpressions index)=some (decode (newEnv index)) := by
        intro index
        by_cases same : index=next
        · subst index
          simpa only [newExpressions,newEnv,Function.update_self] using checked
        · simpa only [newExpressions,newEnv,Function.update_of_ne same] using valid index
      exact ih (next+1) newEnv newExpressions updated answer _ later

theorem finish_checked {T S R Q : Type} [CommRing R] [CommRing Q]
    (ops : SEAProgramWork.Arithmetic T S) (expressionsOps : SEAProgramSemantics.Arithmetic (Expression R))
    (coefficients : R→+*Q) (decode : T→Q) (meaning : Meaning ops expressionsOps coefficients decode)
    (code : List Instruction) (next : Nat) (env : Environment T) (expressions : Environment (Expression R))
    (valid : ∀ index,checkedValue coefficients (expressions index)=some (decode (env index)))
    (outputs : List Nat) (state : S) (answer : List T)
    (returned : (finish ops code next env outputs state).value=some answer) :
    (outputs.map (fun index => checkedValue coefficients (evaluate expressionsOps code next expressions index)))=
      answer.map (fun value => some (decode value)) := by
  obtain ⟨result,bodyReturned,done⟩ := returned_bind _ _ state answer returned
  have same : outputs.map result=answer := Option.some.inj done
  have body := run_checked ops expressionsOps coefficients decode meaning code next env expressions valid result state bodyReturned
  rw [←same,List.map_map]
  exact List.map_congr_left (fun index _ => body index)

end Cryptopals.SEAProgramCheckedSemantics
