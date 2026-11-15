import CollisionSourceSearch
import JouxFull

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionJouxController

abbrev Byte := CollisionCounterEncoding.Byte
abbrev Block := List Byte

structure Report (State : Type) where
  pairs : List (Block × Block)
  state : State
  calls : Nat

variable {State : Type} [Fintype State] [DecidableEq State]

def step (compress : State → Block → State) (encode : State → Nat)
    (domains : Nat → Byte) (level : Nat) (state : State) :
    CollisionSourceSearch.NativeReport Block State :=
  CollisionSourceSearch.nativeSameScan (compress state) encode (fun _ => none)
    (CollisionCounterEncoding.candidates (domains level) (Fintype.card State))

/-- The source loop: search at the current state, append the pair, advance
using its cached output, and add its actual first-hit call count. -/
def build (compress : State → Block → State) (encode : State → Nat)
    (domains : Nat → Byte) : Nat → Nat → State → Option (Report State)
  | 0, _, state => some ⟨[], state, 0⟩
  | levels + 1, level, state =>
      let collision := step compress encode domains level state
      match collision.hit with
      | none => none
      | some (left, right, output) =>
          match build compress encode domains levels (level + 1) output with
          | none => none
          | some rest => some ⟨(left, right) :: rest.pairs, rest.state,
              collision.calls + rest.calls⟩

def Invariant (compress : State → Block → State) (initial : State)
    (levels : Nat) (report : Report State) : Prop :=
  report.pairs.length = levels ∧
  JouxFull.validPairs compress initial report.pairs ∧
  (∀ pair ∈ report.pairs, pair.1 ≠ pair.2 ∧ pair.1.length = 16 ∧ pair.2.length = 16) ∧
  JouxFull.finalState compress initial report.pairs = report.state ∧
  report.calls ≤ levels * (Fintype.card State + 1)

theorem step_total (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (domains : Nat → Byte)
    (level : Nat) (state : State) (fits : Fintype.card State < 256 ^ 15) :
    ∃ left right output,
      (step compress encode domains level state).hit = some (left, right, output) ∧
      left ≠ right ∧ compress state left = output ∧ compress state right = output ∧
      left.length = 16 ∧ right.length = 16 ∧
      (step compress encode domains level state).calls ≤ Fintype.card State + 1 := by
  exact CollisionSourceSearch.native_counter_step_total encode injective
    (compress state) (domains level) fits

theorem build_total (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (domains : Nat → Byte)
    (levels level : Nat) (initial : State) (fits : Fintype.card State < 256 ^ 15) :
    ∃ report, build compress encode domains levels level initial = some report ∧
      Invariant compress initial levels report := by
  induction levels generalizing level initial with
  | zero =>
      refine ⟨⟨[], initial, 0⟩, rfl, ?_⟩
      simp [Invariant, JouxFull.validPairs, JouxFull.finalState]
  | succ levels ih =>
      obtain ⟨left, right, output, hit, different, leftOutput, rightOutput,
        leftWidth, rightWidth, calls⟩ := step_total compress encode injective domains level initial fits
      obtain ⟨rest, built, count, valid, distinct, final, bound⟩ := ih (level + 1) output
      refine ⟨⟨(left, right) :: rest.pairs, rest.state,
        (step compress encode domains level initial).calls + rest.calls⟩, ?_, ?_⟩
      · simp only [build, hit, built]
      · refine ⟨by simp [count], ?_, ?_, ?_, ?_⟩
        · change compress initial left = compress initial right ∧ _
          exact ⟨leftOutput.trans rightOutput.symm, leftOutput ▸ valid⟩
        · intro pair member
          rcases List.mem_cons.mp member with rfl | later
          · exact ⟨different, leftWidth, rightWidth⟩
          · exact distinct pair later
        · change JouxFull.finalState compress (compress initial left) rest.pairs = rest.state
          rw [leftOutput]
          exact final
        · dsimp
          rw [Nat.succ_mul]
          omega

theorem returned_invariant (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (domains : Nat → Byte)
    (levels level : Nat) (initial : State) (fits : Fintype.card State < 256 ^ 15)
    (report : Report State) (returned : build compress encode domains levels level initial = some report) :
    Invariant compress initial levels report := by
  obtain ⟨actual, built, valid⟩ := build_total compress encode injective domains levels level initial fits
  have equal : actual = report := Option.some.inj (built.symm.trans returned)
  exact equal ▸ valid

omit [DecidableEq State] in
theorem generated_message_count (compress : State → Block → State) (initial : State)
    (levels : Nat) (report : Report State) (valid : Invariant compress initial levels report) :
    (JouxFull.paths report.pairs).length = 2 ^ levels := by
  rw [JouxFull.paths_count, valid.1]

omit [DecidableEq State] in
theorem generated_messages_distinct (compress : State → Block → State) (initial : State)
    (levels : Nat) (report : Report State) (valid : Invariant compress initial levels report) :
    (JouxFull.paths report.pairs).Nodup :=
  JouxFull.paths_nodup report.pairs (fun pair member => (valid.2.2.1 pair member).1)

omit [DecidableEq State] in
theorem generated_message_length (compress : State → Block → State) (initial : State)
    (levels : Nat) (report : Report State) (valid : Invariant compress initial levels report)
    (message : List Block) (member : message ∈ JouxFull.paths report.pairs) :
    message.length = levels :=
  (JouxFull.paths_equal_length report.pairs message member).trans valid.1

omit [DecidableEq State] in
theorem generated_message_state (compress : State → Block → State) (initial : State)
    (levels : Nat) (report : Report State) (valid : Invariant compress initial levels report)
    (message : List Block) (member : message ∈ JouxFull.paths report.pairs) :
    Joux.iterate compress initial message = report.state :=
  (JouxFull.every_path_reaches compress initial report.pairs valid.2.1 message member).trans valid.2.2.2.1

omit [DecidableEq State] in
theorem generated_padded_state (compress : State → Block → State) (pad : Nat → List Block)
    (initial : State) (levels : Nat) (report : Report State)
    (valid : Invariant compress initial levels report)
    (message : List Block) (member : message ∈ JouxFull.paths report.pairs) :
    Joux.iterate compress initial (message ++ pad message.length) =
      Joux.iterate compress report.state (pad levels) := by
  rw [Joux.iterate_append, generated_message_state compress initial levels report valid message member,
    generated_message_length compress initial levels report valid message member]

omit [DecidableEq State] in
theorem generated_padded_collision (compress : State → Block → State) (pad : Nat → List Block)
    (initial : State) (levels : Nat) (report : Report State)
    (valid : Invariant compress initial levels report)
    (left right : List Block) (leftIn : left ∈ JouxFull.paths report.pairs)
    (rightIn : right ∈ JouxFull.paths report.pairs) :
    Joux.iterate compress initial (left ++ pad left.length) =
      Joux.iterate compress initial (right ++ pad right.length) := by
  rw [generated_padded_state compress pad initial levels report valid left leftIn,
    generated_padded_state compress pad initial levels report valid right rightIn]

end Cryptopals.CollisionJouxController
