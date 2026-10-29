import SEAHeightProgram

set_option autoImplicit false

/-! A source program made exclusively of total reached primitives returns
an environment. This is independent of any work bound or supplied trace. -/
namespace Cryptopals.SEAHeightProgramTotal

open SEAHeightProgram SEAStateResult

theorem run_total {O S : Type} (ops : Arithmetic O S) (code : List (Instruction O))
    (total : ∀ instruction ∈ code, ∀ left right state,
      ∃ value, (ops.execute instruction.operation left right state).value=some value)
    (next : Nat) (env : Environment) (state : S) :
    ∃ after, (run ops code next env state).value=some after := by
  induction code generalizing next env state with
  | nil => exact ⟨env,rfl⟩
  | cons first rest ih =>
    obtain ⟨value,found⟩ := total first List.mem_cons_self (env first.left) (env first.right) state
    obtain ⟨after,later⟩ := ih (fun instruction member => total instruction (List.mem_cons_of_mem first member))
      (next+1) (Function.update env next value) (ops.execute first.operation (env first.left) (env first.right) state).state
    exact ⟨after,by simp only [SEAHeightProgram.run,SEAStateResult.bind,found,later]⟩

end Cryptopals.SEAHeightProgramTotal
