import SEAHeightProgramSemantics

set_option autoImplicit false

/-! A finite, shared register certificate for a fresh-register program.
The certificate checks every reached arithmetic equation. No interpreter
expansion into an exponentially duplicated expression tree is needed. -/
namespace Cryptopals.SEAHeightProgramCertificate

open SEAHeightProgram SEAHeightProgramSemantics

def Certificate {O D : Type} (ops : O → D → D → D) (values : Nat → D) :
    List (Instruction O) → Nat → Prop
  | [],_ => True
  | i::rest,next =>
      i.left < next ∧ i.right < next ∧
      ops i.operation (values i.left) (values i.right)=values next ∧
      Certificate ops values rest (next+1)

theorem evaluate_agrees {O D : Type} (ops : O → D → D → D)
    (values : Nat → D) (code : List (Instruction O)) (next : Nat)
    (certificate : Certificate ops values code next) (env : Nat → D)
    (initial : ∀ i, i<next → env i=values i) :
    ∀ i, i<next+code.length → evaluate ops code next env i=values i := by
  induction code generalizing next env with
  | nil => simpa only [evaluate,List.length_nil,Nat.add_zero] using initial
  | cons first rest ih =>
      obtain ⟨left,right,equation,tail⟩ := certificate
      have fresh : ∀ i, i<next+1 →
          Function.update env next (ops first.operation (env first.left) (env first.right)) i=values i := by
        intro i bound
        by_cases same : i=next
        · subst i
          simpa only [Function.update_self,initial first.left left,initial first.right right] using equation
        · rw [Function.update_of_ne same]
          exact initial i (by omega)
      intro i bound
      exact ih (next+1) tail _ fresh i (by simpa only [List.length_cons,Nat.add_assoc,Nat.add_comm 1] using bound)

end Cryptopals.SEAHeightProgramCertificate
