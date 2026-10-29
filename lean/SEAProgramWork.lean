import SEAStateResult

set_option autoImplicit false

/-! Straight-line arithmetic with named-register sharing and actual cache
threading. An unsuccessful primitive stops the program and retains its
work and state. Prices depend only on original parameters and static
instruction payloads, never on a measured intermediate value. -/
namespace Cryptopals.SEAProgramWork

open SEAStateResult

inductive Unary where
  | neg | inverse | guard
  | power (exponent : Nat)
  deriving DecidableEq

inductive Binary where
  | add | sub | mul | div
  | partialDerivative (dx dy : Nat)
  deriving DecidableEq

inductive Instruction where
  | constant (value : Int)
  | unary (operation : Unary) (source : Nat)
  | binary (operation : Binary) (left right : Nat)
  deriving DecidableEq

abbrev Environment (T : Type) := Nat → T

structure Arithmetic (T S : Type) where
  constant : Int → Action T S
  unary : Unary → T → Action T S
  binary : Binary → T → T → Action T S

structure Prices where
  constant : Int → Nat
  unary : Unary → Nat
  binary : Binary → Nat

structure Safe {T S : Type} (ops : Arithmetic T S) (prices : Prices) : Prop where
  constant : ∀ n, Bounded (fun _ => True) (fun _ => True) (prices.constant n) (ops.constant n)
  unary : ∀ operation value, Bounded (fun _ => True) (fun _ => True) (prices.unary operation) (ops.unary operation value)
  binary : ∀ operation left right,
    Bounded (fun _ => True) (fun _ => True) (prices.binary operation) (ops.binary operation left right)

def references : Instruction → List Nat
  | .constant _ => []
  | .unary _ source => [source]
  | .binary _ left right => [left,right]

def Scoped : Nat → List Instruction → Prop
  | _,[] => True
  | next,instruction::rest => (∀ index∈references instruction,index < next) ∧ Scoped (next+1) rest

def instruction {T S : Type} (ops : Arithmetic T S) (env : Environment T) : Instruction → Action T S
  | .constant value => ops.constant value
  | .unary operation source => ops.unary operation (env source)
  | .binary operation left right => ops.binary operation (env left) (env right)

def price (prices : Prices) : Instruction → Nat
  | .constant value => prices.constant value
  | .unary operation _ => prices.unary operation
  | .binary operation _ _ => prices.binary operation

def budget (prices : Prices) : List Instruction → Nat
  | [] => 0
  | first::rest => price prices first+budget prices rest+1

def run {T S : Type} (ops : Arithmetic T S) : List Instruction → Nat → Environment T → Action (Environment T) S
  | [],_,env => pure env
  | first::rest,next,env => bind (instruction ops env first) fun value =>
      run ops rest (next+1) (Function.update env next value)

theorem instruction_bounded {T S : Type} (ops : Arithmetic T S) (prices : Prices) (safe : Safe ops prices)
    (env : Environment T) (step : Instruction) :
    Bounded (fun _ => True) (fun _ => True) (price prices step) (instruction ops env step) := by
  cases step with
  | constant value => exact safe.constant value
  | unary operation source => exact safe.unary operation (env source)
  | binary operation left right => exact safe.binary operation (env left) (env right)

theorem run_bounded {T S : Type} (ops : Arithmetic T S) (prices : Prices) (safe : Safe ops prices)
    (code : List Instruction) (next : Nat) (env : Environment T) :
    Bounded (fun _ => True) (fun _ => True) (budget prices code) (run ops code next env) := by
  induction code generalizing next env with
  | nil => exact pure_bounded _ _ env True.intro
  | cons first rest ih =>
      exact bind_bounded _ _ _ _ _ _ _ (instruction_bounded ops prices safe env first)
        (fun value _ => ih (next+1) (Function.update env next value))

theorem failed_first {T S : Type} (ops : Arithmetic T S) (first : Instruction) (rest : List Instruction)
    (next : Nat) (env : Environment T) (state : S) (failed : (instruction ops env first state).value=none) :
    run ops (first::rest) next env state=
      ⟨none,(instruction ops env first state).state,(instruction ops env first state).cost+1⟩ :=
  SEAStateResult.failed_bind _ _ state failed

theorem retained_old_register (T : Type) (env : Environment T) (next index : Nat) (value : T)
    (old : index < next) : Function.update env next value index=env index := by
  exact Function.update_of_ne (Nat.ne_of_lt old) value env

theorem fresh_register (T : Type) (env : Environment T) (next : Nat) (value : T) :
    Function.update env next value next=value := Function.update_self _ _ _

theorem returned_old_registers {T S : Type} (ops : Arithmetic T S) (code : List Instruction)
    (next : Nat) (env answer : Environment T) (state : S)
    (returned : (run ops code next env state).value=some answer) :
    ∀ index, index < next → answer index=env index := by
  induction code generalizing next env state with
  | nil =>
      have equal : env=answer := Option.some.inj returned
      intro index _
      rw [← equal]
  | cons first rest ih =>
      obtain ⟨value,_,later⟩ := SEAStateResult.returned_bind _ _ state answer returned
      intro index old
      have preserved := ih (next+1) (Function.update env next value) (instruction ops env first state).state later index (by omega)
      exact preserved.trans (retained_old_register T env next index value old)

def finish {T S : Type} (ops : Arithmetic T S) (code : List Instruction) (next : Nat)
    (env : Environment T) (outputs : List Nat) : Action (List T) S :=
  bind (run ops code next env) fun result => pure (outputs.map result)

theorem finish_bounded {T S : Type} (ops : Arithmetic T S) (prices : Prices) (safe : Safe ops prices)
    (code : List Instruction) (next : Nat) (env : Environment T) (outputs : List Nat) :
    Bounded (fun _ => True) (fun _ => True) (budget prices code+1) (finish ops code next env outputs) := by
  have body := bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ 0 _ _
    (run_bounded ops prices safe code next env) (fun result _ => pure_bounded _ _ (outputs.map result) True.intro)
  simpa only [finish,Nat.add_zero] using body

theorem returned_output_length {T S : Type} (ops : Arithmetic T S) (code : List Instruction)
    (next : Nat) (env : Environment T) (outputs : List Nat) (state : S) (answer : List T)
    (returned : (finish ops code next env outputs state).value=some answer) : answer.length=outputs.length := by
  obtain ⟨result,_,done⟩ := SEAStateResult.returned_bind _ _ state answer returned
  have equal : outputs.map result=answer := Option.some.inj done
  rw [← equal,List.length_map]

theorem scoped_append (left right : List Instruction) (next : Nat) :
    Scoped next (left++right) ↔ Scoped next left ∧ Scoped (next+left.length) right := by
  induction left generalizing next with
  | nil => simp only [List.nil_append,Scoped,List.length_nil,Nat.add_zero,true_and]
  | cons first rest ih =>
      simp only [List.cons_append,Scoped,ih,List.length_cons]
      rw [show next+1+rest.length=next+(rest.length+1) by omega]
      exact and_assoc.symm

theorem budget_append (prices : Prices) (left right : List Instruction) :
    budget prices (left++right)=budget prices left+budget prices right := by
  induction left with
  | nil => simp only [List.nil_append,budget,Nat.zero_add]
  | cons first rest ih => simp only [List.cons_append,budget,ih]; omega

end Cryptopals.SEAProgramWork
