import SEAHeightProgram

set_option autoImplicit false

/-! Static budgets depend on height/price functions, not runtime values
or implementations. Successful once-only execution preserves any proved
primitive interpretation; rejected work has no invented successful suffix. -/
namespace Cryptopals.SEAHeightProgramSemantics

open SEAHeightProgram SEAStateResult

theorem propagate_congr {O S T : Type} (left : Arithmetic O S) (right : Arithmetic O T)
    (same : left.height=right.height) (code : List (Instruction O)) (next : Nat) (widths : Widths) :
    propagate left code next widths=propagate right code next widths := by
  induction code generalizing next widths with
  | nil => rfl
  | cons i rest ih =>
      simp only [propagate,instructionHeight,same,ih]

theorem budget_congr {O S T : Type} (left : Arithmetic O S) (right : Arithmetic O T)
    (sameHeight : left.height=right.height) (samePrice : left.price=right.price)
    (code : List (Instruction O)) (next : Nat) (widths : Widths) :
    budget left code next widths=budget right code next widths := by
  induction code generalizing next widths with
  | nil => rfl
  | cons i rest ih => simp only [budget,instructionHeight,instructionPrice,sameHeight,samePrice,ih]

def evaluate {O D : Type} (ops : O → D → D → D) : List (Instruction O) → Nat → (Nat → D) → (Nat → D)
  | [],_,env => env
  | i::rest,next,env => evaluate ops rest (next+1)
      (Function.update env next (ops i.operation (env i.left) (env i.right)))

structure Meaning {O S D : Type} (raw : Arithmetic O S) (math : O → D → D → D) (decode : Int → D) : Prop where
  returned : ∀ op left right state answer,
    (raw.execute op left right state).value=some answer → decode answer=math op (decode left) (decode right)

theorem update_decode {D : Type} (decode : Int → D) (env : Environment) (next : Nat) (value : Int) :
    (fun i => decode (Function.update env next value i))=Function.update (fun i => decode (env i)) next (decode value) := by
  funext i
  by_cases equal : i=next
  · subst i
    simp only [Function.update_self]
  · simp only [Function.update_of_ne equal]

theorem run_decodes {O S D : Type} (ops : Arithmetic O S) (math : O → D → D → D) (decode : Int → D)
    (meaning : Meaning ops math decode) (code : List (Instruction O)) (next : Nat)
    (env answer : Environment) (state : S) (returned : (run ops code next env state).value=some answer) :
    (fun i => decode (answer i))=evaluate math code next (fun i => decode (env i)) := by
  induction code generalizing next env state with
  | nil =>
      have same : env=answer := Option.some.inj returned
      rw [← same]
      rfl
  | cons first rest ih =>
      obtain ⟨value,found,later⟩ := returned_bind _ _ state answer returned
      have primitive := meaning.returned first.operation (env first.left) (env first.right) state value found
      have tail := ih (next+1) (Function.update env next value) _ later
      simpa only [evaluate,update_decode,primitive] using tail

end Cryptopals.SEAHeightProgramSemantics
