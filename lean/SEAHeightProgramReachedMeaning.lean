import SEAHeightProgramSemantics

set_option autoImplicit false

/-! A semantic law is needed only for instructions actually present in a
program. This permits exact integer interpretation of arithmetic prefixes
without assigning an artificial integer meaning to a field inverse. -/
namespace Cryptopals.SEAHeightProgramReachedMeaning

open SEAHeightProgram SEAHeightProgramSemantics SEAStateResult

theorem run_decodes_reached {O S D : Type} (ops : Arithmetic O S) (math : O → D → D → D)
    (decode : Int → D) (code : List (Instruction O))
    (law : ∀ instruction ∈ code, ∀ left right state answer,
      (ops.execute instruction.operation left right state).value=some answer →
        decode answer=math instruction.operation (decode left) (decode right))
    (next : Nat) (env answer : Environment) (state : S)
    (returned : (run ops code next env state).value=some answer) :
    (fun i => decode (answer i))=evaluate math code next (fun i => decode (env i)) := by
  induction code generalizing next env state with
  | nil =>
    have same : env=answer := Option.some.inj returned
    rw [← same]
    rfl
  | cons first rest ih =>
    obtain ⟨value,found,later⟩ := returned_bind _ _ state answer returned
    have primitive := law first List.mem_cons_self (env first.left) (env first.right) state value found
    have tail := ih (fun instruction member => law instruction (List.mem_cons_of_mem first member))
      (next+1) (Function.update env next value) _ later
    simpa only [evaluate,update_decode,primitive] using tail

end Cryptopals.SEAHeightProgramReachedMeaning
