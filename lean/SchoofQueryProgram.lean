import SchoofIntegerExceptions

/-! Finite adaptive zero-test programs. A cache implementation may change
state at every reached query; agreeing with the pure zero test suffices to
preserve the complete returned value or exact first split coordinate. -/
namespace Cryptopals.SchoofQueryProgram

open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofIntegerExceptions

inductive Program (R A : Type*) where
  | done (value : A)
  | query (value : R) (next : Bool → Program R A)

def Program.bind {R A B : Type*} (first : Program R A) (next : A → Program R B) : Program R B :=
  match first with
  | .done value => next value
  | .query value branch => .query value (fun flag => (branch flag).bind next)

def ask {R : Type*} (value : R) : Program R Bool := .query value .done

def eval {R A : Type*} (ops : Arithmetic R) : Program R A → Outcome ops A
  | .done value => .returned value
  | .query value next => (check ops value).bind (fun flag => eval ops (next flag))

theorem eval_done {R A : Type*} (ops : Arithmetic R) (value : A) :
    eval ops (.done value) = .returned value := rfl

theorem eval_ask {R : Type*} (ops : Arithmetic R) (value : R) :
    eval ops (ask value) = check ops value := by
  change (check ops value).bind (fun flag => .returned flag) = check ops value
  cases checked : check ops value <;> rfl

theorem outcome_bind_assoc {R A B C : Type*} (ops : Arithmetic R)
    (first : Outcome ops A) (next : A → Outcome ops B) (last : B → Outcome ops C) :
    (first.bind next).bind last = first.bind (fun value => (next value).bind last) := by
  cases first <;> rfl

theorem eval_bind {R A B : Type*} (ops : Arithmetic R)
    (first : Program R A) (next : A → Program R B) :
    eval ops (first.bind next) = (eval ops first).bind (fun value => eval ops (next value)) := by
  induction first with
  | done value => rfl
  | query value branch ih =>
    simp only [Program.bind, eval, outcome_bind_assoc]
    congr 1
    funext flag
    exact ih flag

def evalStateful {R A S : Type*} (ops : Arithmetic R)
    (query : S → R → Option Bool × S)
    (same : ∀ state value, (query state value).1 = ops.isZero value) :
    Program R A → S → Outcome ops A × S
  | .done value, state => (.returned value, state)
  | .query value next, state =>
    let observed := query state value
    match tested : observed.1 with
    | none => (.split value ((same state value).symm.trans tested), observed.2)
    | some flag => evalStateful ops query same (next flag) observed.2

private theorem check_none {R : Type*} (ops : Arithmetic R) (value : R)
    (failed : ops.isZero value = none) : check ops value = .split value failed := by
  unfold check
  split <;> simp_all

private theorem check_some {R : Type*} (ops : Arithmetic R) (value : R) (flag : Bool)
    (returned : ops.isZero value = some flag) : check ops value = .returned flag := by
  unfold check
  split <;> simp_all

theorem evalStateful_erases {R A S : Type*} (ops : Arithmetic R)
    (query : S → R → Option Bool × S)
    (same : ∀ state value, (query state value).1 = ops.isZero value)
    (program : Program R A) (state : S) :
    (evalStateful ops query same program state).1 = eval ops program := by
  induction program generalizing state with
  | done value => rfl
  | query value next ih =>
    rw [evalStateful, eval]
    split
    next tested =>
      have failed : ops.isZero value = none := (same state value).symm.trans tested
      rw [check_none ops value failed]
      rfl
    next flag tested =>
      have returned : ops.isZero value = some flag := (same state value).symm.trans tested
      rw [check_some ops value flag returned]
      exact ih flag (query state value).2

end Cryptopals.SchoofQueryProgram
