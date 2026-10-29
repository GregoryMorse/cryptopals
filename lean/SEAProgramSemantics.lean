import SEAProgramWork

set_option autoImplicit false

/-! Interpretation of a shared-register program. The decoder theorem applies
to each successful primitive, so checked division may still reject. Nothing
assumes that a whole target construction has a successful transcript. -/
namespace Cryptopals.SEAProgramSemantics

open SEAStateResult SEAProgramWork

structure Arithmetic (D : Type) where
  constant : Int → D
  unary : Unary → D → D
  binary : Binary → D → D → D

structure Meaning {T S D : Type} (ops : SEAProgramWork.Arithmetic T S)
    (pureOps : Arithmetic D) (decode : T → D) : Prop where
  constant : ∀ n state value, (ops.constant n state).value=some value → decode value=pureOps.constant n
  unary : ∀ operation x state value, (ops.unary operation x state).value=some value →
    decode value=pureOps.unary operation (decode x)
  binary : ∀ operation x y state value, (ops.binary operation x y state).value=some value →
    decode value=pureOps.binary operation (decode x) (decode y)

def evaluateInstruction {D : Type} (ops : Arithmetic D) (env : Environment D) : Instruction → D
  | .constant n => ops.constant n
  | .unary operation x => ops.unary operation (env x)
  | .binary operation x y => ops.binary operation (env x) (env y)

def evaluate {D : Type} (ops : Arithmetic D) : List Instruction → Nat → Environment D → Environment D
  | [],_,env => env
  | first::rest,next,env =>
      evaluate ops rest (next+1) (Function.update env next (evaluateInstruction ops env first))

theorem decode_update {T D : Type} (decode : T → D) (env : Environment T) (next : Nat) (value : T) :
    (fun i => decode (Function.update env next value i))=Function.update (fun i => decode (env i)) next (decode value) := by
  funext i
  by_cases equal : i=next <;> simp [equal]

theorem instruction_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S)
    (pureOps : Arithmetic D) (decode : T → D) (meaning : Meaning ops pureOps decode)
    (env : Environment T) (step : Instruction) (state : S) (value : T)
    (returned : (instruction ops env step state).value=some value) :
    decode value=evaluateInstruction pureOps (fun i => decode (env i)) step := by
  cases step with
  | constant n => exact meaning.constant n state value returned
  | unary operation x => exact meaning.unary operation (env x) state value returned
  | binary operation x y => exact meaning.binary operation (env x) (env y) state value returned

theorem run_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S)
    (pureOps : Arithmetic D) (decode : T → D) (meaning : Meaning ops pureOps decode)
    (code : List Instruction) (next : Nat) (env answer : Environment T) (state : S)
    (returned : (run ops code next env state).value=some answer) :
    (fun i => decode (answer i))=evaluate pureOps code next (fun i => decode (env i)) := by
  induction code generalizing next env state with
  | nil =>
      have equal : env=answer := Option.some.inj returned
      rw [← equal]
      rfl
  | cons first rest ih =>
      obtain ⟨value,firstReturned,later⟩ := SEAStateResult.returned_bind _ _ state answer returned
      have step := instruction_decodes ops pureOps decode meaning env first state value firstReturned
      have tail := ih (next+1) (Function.update env next value) (instruction ops env first state).state later
      rw [decode_update,step] at tail
      exact tail

theorem finish_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S)
    (pureOps : Arithmetic D) (decode : T → D) (meaning : Meaning ops pureOps decode)
    (code : List Instruction) (next : Nat) (env : Environment T) (outputs : List Nat)
    (state : S) (answer : List T) (returned : (finish ops code next env outputs state).value=some answer) :
    answer.map decode=outputs.map (evaluate pureOps code next (fun i => decode (env i))) := by
  obtain ⟨result,bodyReturned,done⟩ := SEAStateResult.returned_bind _ _ state answer returned
  have equal : outputs.map result=answer := Option.some.inj done
  have body := run_decodes ops pureOps decode meaning code next env result state bodyReturned
  rw [← equal,List.map_map]
  exact congrArg (fun f => outputs.map f) body

theorem evaluate_append {D : Type} (ops : Arithmetic D) (left right : List Instruction)
    (next : Nat) (env : Environment D) :
    evaluate ops (left++right) next env=evaluate ops right (next+left.length) (evaluate ops left next env) := by
  induction left generalizing next env with
  | nil => rfl
  | cons first rest ih =>
      simp only [List.cons_append,evaluate,List.length_cons,ih]
      congr 1
      omega

structure TotalArithmetic {T S : Type} (ops : SEAProgramWork.Arithmetic T S) : Prop where
  constant : ∀ n, Total (fun _ => True) (ops.constant n)
  unary : ∀ operation x, Total (fun _ => True) (ops.unary operation x)
  binary : ∀ operation x y, Total (fun _ => True) (ops.binary operation x y)

theorem instruction_total {T S : Type} (ops : SEAProgramWork.Arithmetic T S) (always : TotalArithmetic ops)
    (env : Environment T) (step : Instruction) : Total (fun _ => True) (instruction ops env step) := by
  cases step with
  | constant n => exact always.constant n
  | unary operation x => exact always.unary operation (env x)
  | binary operation x y => exact always.binary operation (env x) (env y)

theorem run_total {T S : Type} (ops : SEAProgramWork.Arithmetic T S) (always : TotalArithmetic ops)
    (code : List Instruction) (next : Nat) (env : Environment T) : Total (fun _ => True) (run ops code next env) := by
  induction code generalizing next env with
  | nil => exact pure_total _ env
  | cons first rest ih =>
      apply bind_total (fun _ => True) (fun _ => True) _ _
      · exact fun _ _ => ⟨True.intro,fun _ _ => True.intro⟩
      · exact instruction_total ops always env first
      · exact fun value _ => ih (next+1) (Function.update env next value)

end Cryptopals.SEAProgramSemantics
