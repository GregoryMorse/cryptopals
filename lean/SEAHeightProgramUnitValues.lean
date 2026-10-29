import SEAHeightProgram

set_option autoImplicit false

/-! Value-only decomposition of a once-only scalar program. Administrative
work is deliberately not erased from the underlying action; these lemmas
compose return existence and rejection, independently of cost bounds. -/
namespace Cryptopals.SEAHeightProgramUnitValues

open SEAHeightProgram

theorem cons_value {O : Type} (ops : Arithmetic O Unit) (first : Instruction O)
    (rest : List (Instruction O)) (next : Nat) (env : Environment) :
    (run ops (first::rest) next env ()).value=
      (ops.execute first.operation (env first.left) (env first.right) ()).value.bind
        (fun value => (run ops rest (next+1) (Function.update env next value) ()).value) := by
  have state : (ops.execute first.operation (env first.left) (env first.right) ()).state=() := Subsingleton.elim _ _
  simp only [run,SEAStateResult.bind]
  cases found : (ops.execute first.operation (env first.left) (env first.right) ()).value <;>
    simp only [Option.bind_none,Option.bind_some,state]

theorem append_value {O : Type} (ops : Arithmetic O Unit) (left right : List (Instruction O))
    (next : Nat) (env : Environment) :
    (run ops (left++right) next env ()).value=
      (run ops left next env ()).value.bind
        (fun middle => (run ops right (next+left.length) middle ()).value) := by
  induction left generalizing next env with
  | nil => simp only [List.nil_append,run,SEAStateResult.pure,Option.bind_some,List.length_nil,Nat.add_zero]
  | cons first rest ih =>
    rw [List.cons_append,cons_value,cons_value]
    simp_rw [ih]
    rw [Option.bind_assoc]
    have counter : next+1+rest.length=next+(first::rest).length := by simp only [List.length_cons]; omega
    simp only [counter]

theorem returned_append {O : Type} (ops : Arithmetic O Unit) (left right : List (Instruction O))
    (next : Nat) (env middle answer : Environment)
    (initial : (run ops left next env ()).value=some middle)
    (later : (run ops right (next+left.length) middle ()).value=some answer) :
    (run ops (left++right) next env ()).value=some answer := by
  rw [append_value,initial,Option.bind_some]
  exact later

theorem returned_append_witness {O : Type} (ops : Arithmetic O Unit) (left right : List (Instruction O))
    (next : Nat) (env answer : Environment)
    (returned : (run ops (left++right) next env ()).value=some answer) :
    ∃ middle, (run ops left next env ()).value=some middle ∧
      (run ops right (next+left.length) middle ()).value=some answer := by
  rw [append_value] at returned
  cases found : (run ops left next env ()).value with
  | none => simp only [found,Option.bind_none,reduceCtorEq] at returned
  | some middle => exact ⟨middle,rfl,by simpa only [found,Option.bind_some] using returned⟩

end Cryptopals.SEAHeightProgramUnitValues
