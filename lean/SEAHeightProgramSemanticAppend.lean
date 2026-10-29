import SEAHeightProgramSemantics

set_option autoImplicit false

/-! Splitting a shared-register field interpretation at a source branch
boundary preserves the exact result and does not evaluate the prefix twice. -/
namespace Cryptopals.SEAHeightProgramSemanticAppend

open SEAHeightProgram SEAHeightProgramSemantics

theorem evaluate_append {O D : Type} (ops : O → D → D → D) (left right : List (Instruction O))
    (next : Nat) (env : Nat → D) :
    evaluate ops (left++right) next env=
      evaluate ops right (next+left.length) (evaluate ops left next env) := by
  induction left generalizing next env with
  | nil => simp only [List.nil_append,evaluate,List.length_nil,Nat.add_zero]
  | cons first rest ih =>
    simp only [List.cons_append,evaluate,ih,List.length_cons]
    congr 1
    omega

end Cryptopals.SEAHeightProgramSemanticAppend
