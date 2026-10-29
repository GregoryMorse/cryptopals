import SEAStateResult

set_option autoImplicit false

/-! Original-input bit envelopes for a shared-register integer program.
Bounds propagate statically, without measuring an executed intermediate.
Primitive rejection retains its paid prefix and prevents later calls.
The unused argument slot of a unary/constant operation is only metadata. -/
namespace Cryptopals.SEAHeightProgram

open SEAStateResult

abbrev Environment := Nat → Int
abbrev Widths := Nat → Nat
def Within (widths : Widths) (env : Environment) : Prop := ∀ i, (env i).natAbs.size≤widths i

structure Instruction (O : Type) where
  operation : O
  left : Nat := 0
  right : Nat := 0

structure Arithmetic (O S : Type) where
  execute : O → Int → Int → Action Int S
  height : O → Nat → Nat → Nat
  price : O → Nat → Nat → Nat

structure Safe {O S : Type} (ops : Arithmetic O S) (invariant : S → Prop) : Prop where
  bounded : ∀ op left right leftBits rightBits,
    left.natAbs.size≤leftBits → right.natAbs.size≤rightBits →
    Bounded (fun value => value.natAbs.size≤ops.height op leftBits rightBits)
      invariant (ops.price op leftBits rightBits) (ops.execute op left right)

def instructionHeight {O S : Type} (ops : Arithmetic O S) (widths : Widths) (i : Instruction O) : Nat :=
  ops.height i.operation (widths i.left) (widths i.right)

def instructionPrice {O S : Type} (ops : Arithmetic O S) (widths : Widths) (i : Instruction O) : Nat :=
  ops.price i.operation (widths i.left) (widths i.right)

def propagate {O S : Type} (ops : Arithmetic O S) : List (Instruction O) → Nat → Widths → Widths
  | [],_,widths => widths
  | i::rest,next,widths => propagate ops rest (next+1) (Function.update widths next (instructionHeight ops widths i))

def budget {O S : Type} (ops : Arithmetic O S) : List (Instruction O) → Nat → Widths → Nat
  | [],_,_ => 0
  | i::rest,next,widths => instructionPrice ops widths i+
      budget ops rest (next+1) (Function.update widths next (instructionHeight ops widths i))+1

def run {O S : Type} (ops : Arithmetic O S) : List (Instruction O) → Nat → Environment → Action Environment S
  | [],_,env => pure env
  | i::rest,next,env => bind (ops.execute i.operation (env i.left) (env i.right)) fun value =>
      run ops rest (next+1) (Function.update env next value)

theorem update_within (widths : Widths) (env : Environment) (valid : Within widths env)
    (next height : Nat) (value : Int) (bounded : value.natAbs.size≤height) :
    Within (Function.update widths next height) (Function.update env next value) := by
  intro i
  by_cases equal : i=next
  · subst i
    simpa only [Function.update_self] using bounded
  · simpa only [Function.update_of_ne equal] using valid i

theorem run_bounded {O S : Type} (ops : Arithmetic O S) (invariant : S → Prop) (safe : Safe ops invariant)
    (code : List (Instruction O)) (next : Nat) (widths : Widths) (env : Environment) (valid : Within widths env) :
    Bounded (Within (propagate ops code next widths)) invariant (budget ops code next widths) (run ops code next env) := by
  induction code generalizing next widths env with
  | nil => exact pure_bounded _ _ env valid
  | cons i rest ih =>
      exact bind_bounded _ _ _ _ _ _ _
        (safe.bounded i.operation (env i.left) (env i.right) (widths i.left) (widths i.right) (valid i.left) (valid i.right))
        (fun value bounded => ih (next+1) (Function.update widths next (instructionHeight ops widths i))
          (Function.update env next value) (update_within widths env valid next _ value bounded))

theorem propagate_append {O S : Type} (ops : Arithmetic O S) (left right : List (Instruction O))
    (next : Nat) (widths : Widths) :
    propagate ops (left++right) next widths=propagate ops right (next+left.length) (propagate ops left next widths) := by
  induction left generalizing next widths with
  | nil => simp only [List.nil_append,propagate,List.length_nil,Nat.add_zero]
  | cons i rest ih =>
      simp only [List.cons_append,propagate,ih,List.length_cons]
      congr 1; omega

theorem budget_append {O S : Type} (ops : Arithmetic O S) (left right : List (Instruction O))
    (next : Nat) (widths : Widths) :
    budget ops (left++right) next widths=budget ops left next widths+
      budget ops right (next+left.length) (propagate ops left next widths) := by
  induction left generalizing next widths with
  | nil => simp only [List.nil_append,budget,propagate,List.length_nil,Nat.add_zero,Nat.zero_add]
  | cons i rest ih =>
      simp only [List.cons_append,budget,propagate,ih,List.length_cons]
      rw [show next+1+rest.length=next+(rest.length+1) by omega]
      omega

theorem prefix_budget {O S : Type} (ops : Arithmetic O S) (left right : List (Instruction O))
    (next : Nat) (widths : Widths) : budget ops left next widths≤budget ops (left++right) next widths := by
  rw [budget_append]
  omega

theorem failed_first {O S : Type} (ops : Arithmetic O S) (i : Instruction O) (rest : List (Instruction O))
    (next : Nat) (env : Environment) (state : S)
    (failed : (ops.execute i.operation (env i.left) (env i.right) state).value=none) :
    run ops (i::rest) next env state=
      ⟨none,(ops.execute i.operation (env i.left) (env i.right) state).state,
        (ops.execute i.operation (env i.left) (env i.right) state).cost+1⟩ :=
  failed_bind _ _ state failed

theorem old_registers {O S : Type} (ops : Arithmetic O S) (code : List (Instruction O)) (next : Nat)
    (env answer : Environment) (state : S) (returned : (run ops code next env state).value=some answer) :
    ∀ i<next, answer i=env i := by
  induction code generalizing next env state with
  | nil =>
      have same : env=answer := Option.some.inj returned
      intro i _
      rw [← same]
  | cons first rest ih =>
      obtain ⟨value,_,later⟩ := returned_bind _ _ state answer returned
      intro i old
      exact (ih (next+1) (Function.update env next value) _ later i (by omega)).trans
        (Function.update_of_ne (Nat.ne_of_lt old) value env)

end Cryptopals.SEAHeightProgram
