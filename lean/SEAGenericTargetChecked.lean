import SEAGenericTargetProgram
import SEAProgramCheckedSemantics

set_option autoImplicit false
set_option Elab.async false

/-! Preserve every checked inverse through the actual 122-instruction
target. This is a composition theorem for the real register program,
not an inference from its totalized field-value formula. -/
namespace Cryptopals.SEAGenericTargetChecked

open SEAProgramWork SEAProgramCheckedSemantics SEAEtaRationalExpression59 SEAUnitCheckedExpression59

theorem initial_checked {T R Q : Type} [CommRing R] [CommRing Q]
    (coefficients : R →+* Q) (decode : T → Q) (a b g : T) (ae be ge : Expression R)
    (ha : checkedValue coefficients ae=some (decode a))
    (hb : checkedValue coefficients be=some (decode b))
    (hg : checkedValue coefficients ge=some (decode g)) :
    ∀ index, checkedValue coefficients (SEAGenericTargetProgram.initial ae be ge index)=
      some (decode (SEAGenericTargetProgram.initial a b g index)) := by
  intro index
  unfold SEAGenericTargetProgram.initial
  split
  · exact ha
  · split
    · exact hb
    · exact hg

theorem returned_checked {T S R Q : Type} [CommRing R] [CommRing Q]
    (ops : SEAProgramWork.Arithmetic T S)
    (expressionsOps : SEAElkiesProposalProgram59.Arithmetic (Expression R))
    (coefficients : R →+* Q) (decode : T → Q)
    (meaning : Meaning ops (SEAGenericTargetProgram.pureArithmetic expressionsOps) coefficients decode)
    (ell s : Nat) (a b g : T) (ae be ge : Expression R)
    (ha : checkedValue coefficients ae=some (decode a))
    (hb : checkedValue coefficients be=some (decode b))
    (hg : checkedValue coefficients ge=some (decode g))
    (state : S) (answer : List T)
    (returned : (SEAGenericTargetProgram.compute ops ell s a b g state).value=some answer) :
    let target := SEAElkiesProposalProgram59.genericProposal expressionsOps ell s ae be ge
    [checkedValue coefficients target.a, checkedValue coefficients target.b,
      checkedValue coefficients target.coordinateSum]=answer.map (fun value => some (decode value)) := by
  have result := finish_checked ops (SEAGenericTargetProgram.pureArithmetic expressionsOps)
    coefficients decode meaning (SEAGenericTargetProgram.code ell s) 3
    (SEAGenericTargetProgram.initial a b g) (SEAGenericTargetProgram.initial ae be ge)
    (initial_checked coefficients decode a b g ae be ge ha hb hg)
    SEAGenericTargetProgram.outputs state answer returned
  have output := congrArg (List.map (checkedValue coefficients))
    (SEAGenericTargetProgram.pure_outputs expressionsOps ell s ae be ge)
  simp only [List.map_map,Function.comp_def] at output
  rw [output] at result
  simpa only [List.map_cons,List.map_nil] using result

theorem returned_branch_checked {T S R Q : Type} [CommRing R] [CommRing Q]
    (ops : SEAProgramWork.Arithmetic T S)
    (expressionsOps : SEAElkiesProposalProgram59.Arithmetic (Expression R))
    (coefficients : R →+* Q) (decode : T → Q)
    (meaning : Meaning ops (SEAGenericTargetProgram.pureArithmetic expressionsOps) coefficients decode)
    (ell s : Nat) (a b g : T) (ae be ge : Expression R)
    (ha : checkedValue coefficients ae=some (decode a))
    (hb : checkedValue coefficients be=some (decode b))
    (hg : checkedValue coefficients ge=some (decode g))
    (state : S) (answer : List T)
    (returned : (SEAGenericTargetProgram.compute ops ell s a b g state).value=some answer) :
    ∃ value : Q, checkedValue coefficients
      (SEAElkiesProposalProgram59.genericProposal expressionsOps ell s ae be ge).b=some value := by
  have result := returned_checked ops expressionsOps coefficients decode meaning ell s a b g
    ae be ge ha hb hg state answer returned
  have arity := SEAGenericTargetProgram.returned_arity ops ell s a b g state answer returned
  cases answer with
  | nil => simp only [List.length_nil] at arity; omega
  | cons first rest =>
      cases rest with
      | nil => simp only [List.length_cons,List.length_nil] at arity; omega
      | cons second tail =>
          refine ⟨decode second, ?_⟩
          have entry := congrArg (fun values : List (Option Q) => values[1]?) result
          simpa only [List.map_cons,List.getElem?_cons_succ,List.getElem?_cons_zero,Option.some.injEq] using entry

end Cryptopals.SEAGenericTargetChecked
