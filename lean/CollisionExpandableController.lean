import CollisionCrossController
import CollisionByteMessages
import ExpandableFull

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionExpandableController

open CollisionJouxController

variable {State : Type} [DecidableEq State]

def counters (domain : Byte) (count : Nat) : List Block :=
  (List.range count).map (CollisionCounterEncoding.block domain)

def shortInputs (level count : Nat) := counters (BitVec.ofNat 8 (16 + level)) count
def longInputs (level count : Nat) := counters (BitVec.ofNat 8 (16 + level) ^^^ 128) count
def dummy (remaining level : Nat) := counters (BitVec.ofNat 8 (64 + level)) (2 ^ remaining)

theorem counters_length (domain : Byte) (count : Nat) : (counters domain count).length = count := by
  simp [counters]

theorem counters_width (domain : Byte) (count : Nat) :
    CollisionByteMessages.UniformWidth 16 (counters domain count) := by
  intro block member
  obtain ⟨value, _, rfl⟩ := List.mem_map.mp member
  exact CollisionCounterEncoding.block_width domain value

structure Report (State : Type) where
  stages : List (List Block × List Block)
  state : State
  calls : Nat

def attempt (compress : State → Block → State) (encode : State → Nat)
    (first rounds remaining level : Nat) (state : State) :=
  CollisionCrossController.batches (compress state)
    (compress (Joux.iterate compress state (dummy remaining level))) encode
    (shortInputs level) (longInputs level) (CollisionSearchSchedule.budgets first rounds)

def build (compress : State → Block → State) (encode : State → Nat) (first rounds : Nat) :
    Nat → Nat → State → Option (Report State)
  | 0, _, state => some ⟨[], state, 0⟩
  | remaining + 1, level, state =>
      let collision := attempt compress encode first rounds remaining level state
      match collision.hit with
      | none => none
      | some (short, tail, output) =>
          match build compress encode first rounds remaining (level + 1) output with
          | none => none
          | some rest => some ⟨([short], dummy remaining level ++ [tail]) :: rest.stages,
              rest.state, (dummy remaining level).length + collision.calls + rest.calls⟩

omit [DecidableEq State] in
def Invariant (compress : State → Block → State) (initial : State) (first rounds levels : Nat)
    (report : Report State) : Prop :=
  report.stages.length = levels ∧
  ExpandableFull.validStages compress initial report.stages ∧
  ExpandableFull.wellSized report.stages ∧
  ExpandableFull.finalState compress initial report.stages = report.state ∧
  report.calls ≤ levels * CollisionSearchSchedule.completeBatchCap first rounds +
    CollisionConstructionCosts.dummyBlocks levels ∧
  ∀ stage ∈ report.stages, CollisionByteMessages.UniformWidth 16 stage.1 ∧
    CollisionByteMessages.UniformWidth 16 stage.2

omit [DecidableEq State] in
theorem dummy_work_succ (levels : Nat) :
    CollisionConstructionCosts.dummyBlocks (levels + 1) =
      CollisionConstructionCosts.dummyBlocks levels + 2 ^ levels := by
  simp [CollisionConstructionCosts.dummyBlocks, CollisionSearchSchedule.budgets_succ]

theorem attempt_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds remaining level : Nat) (state : State) :
    (attempt compress encode first rounds remaining level state).calls ≤
      CollisionSearchSchedule.completeBatchCap first rounds := by
  apply CollisionCrossController.doubling_work_bound _ _ _ injective
  intro count _
  exact ⟨counters_length _ _, counters_length _ _⟩

theorem attempt_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds remaining level : Nat) (state : State)
    (short tail : Block) (output : State)
    (found : (attempt compress encode first rounds remaining level state).hit = some (short, tail, output)) :
    compress state short = output ∧
    compress (Joux.iterate compress state (dummy remaining level)) tail = output ∧
    short.length = 16 ∧ tail.length = 16 := by
  obtain ⟨count, _, localHit⟩ := CollisionCrossController.batches_origin _ _ _ _ _ _ _ found
  obtain ⟨shortIn, longIn, shortOutput, longOutput⟩ :=
    CollisionCrossController.search_sound _ _ encode injective _ _ short tail output localHit
  exact ⟨shortOutput, longOutput, counters_width _ _ short shortIn, counters_width _ _ tail longIn⟩

theorem build_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels level : Nat) (initial : State)
    (report : Report State) (returned : build compress encode first rounds levels level initial = some report) :
    Invariant compress initial first rounds levels report := by
  induction levels generalizing level initial report with
  | zero =>
      simp only [build, Option.some.injEq] at returned
      subst report
      simp [Invariant, ExpandableFull.validStages, ExpandableFull.wellSized,
        ExpandableFull.finalState, CollisionConstructionCosts.dummyBlocks, CollisionSearchSchedule.budgets]
  | succ levels ih =>
      cases hit : (attempt compress encode first rounds levels level initial).hit with
      | none => simp [build, hit] at returned
      | some triple =>
          rcases triple with ⟨short, tail, output⟩
          cases built : build compress encode first rounds levels (level + 1) output with
          | none => simp [build, hit, built] at returned
          | some rest =>
              simp only [build, hit, built, Option.some.injEq] at returned
              subst report
              obtain ⟨shortOutput, longOutput, shortWidth, tailWidth⟩ :=
                attempt_sound compress encode injective first rounds levels level initial short tail output hit
              obtain ⟨count, valid, sized, final, work, widths⟩ := ih (level + 1) output rest built
              have longState : Joux.iterate compress initial (dummy levels level ++ [tail]) = output := by
                rw [Joux.iterate_append]
                exact longOutput
              have shortState : Joux.iterate compress initial [short] = output := shortOutput
              refine ⟨by simp [count], ?_, ?_, ?_, ?_, ?_⟩
              · change Joux.iterate compress initial [short] =
                    Joux.iterate compress initial (dummy levels level ++ [tail]) ∧ _
                rw [shortState, longState]
                exact ⟨rfl, valid⟩
              · change ([short] : List Block).length = 1 ∧
                    (dummy levels level ++ [tail]).length = 1 + 2 ^ rest.stages.length ∧ _
                exact ⟨rfl, by simp [dummy, counters_length, count, Nat.add_comm], sized⟩
              · change ExpandableFull.finalState compress (Joux.iterate compress initial [short]) rest.stages = rest.state
                rw [shortState]
                exact final
              · have bound := attempt_bound compress encode injective first rounds levels level initial
                change (dummy levels level).length + _ + rest.calls ≤ _
                rw [show (dummy levels level).length = 2 ^ levels from counters_length _ _, dummy_work_succ,
                  Nat.succ_mul]
                omega
              · intro stage member
                rcases List.mem_cons.mp member with rfl | later
                · constructor
                  · intro block member
                    simpa using (List.mem_singleton.mp member ▸ shortWidth)
                  · intro block member
                    rcases List.mem_append.mp member with inDummy | inTail
                    · exact counters_width _ _ block inDummy
                    · simpa using (List.mem_singleton.mp inTail ▸ tailWidth)
                · exact widths stage later

theorem every_length_reaches (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels level wanted : Nat) (initial : State)
    (report : Report State) (returned : build compress encode first rounds levels level initial = some report)
    (inside : levels ≤ wanted ∧ wanted < levels + 2 ^ levels) :
    ∃ choices : List Bool, choices.length = levels ∧
      (ExpandableFull.selected report.stages choices).length = wanted ∧
      Joux.iterate compress initial (ExpandableFull.selected report.stages choices) = report.state := by
  obtain ⟨count, valid, sized, final, _⟩ := build_sound compress encode injective first rounds levels level initial report returned
  obtain ⟨choices, aligned, length⟩ := ExpandableFull.every_length report.stages sized wanted (by simpa [count] using inside)
  exact ⟨choices, aligned.trans count, length,
    (ExpandableFull.selected_reaches compress initial report.stages choices valid aligned).trans final⟩

omit [DecidableEq State] in
def Intersection (compress : State → Block → State) (first rounds remaining level : Nat)
    (state : State) : Prop :=
  ∃ count ∈ CollisionSearchSchedule.budgets first rounds,
    ∃ short ∈ shortInputs level count, ∃ tail ∈ longInputs level count,
      compress state short = compress (Joux.iterate compress state (dummy remaining level)) tail

theorem attempt_failure_iff (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds remaining level : Nat) (state : State) :
    (attempt compress encode first rounds remaining level state).hit = none ↔
      ¬ Intersection compress first rounds remaining level state := by
  rw [attempt, CollisionCrossController.batches_failure_iff _ _ _ injective]
  simp only [Intersection, not_exists, not_and]

theorem attempt_completes (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds remaining level : Nat) (state : State)
    (overlap : Intersection compress first rounds remaining level state) :
    ∃ triple, (attempt compress encode first rounds remaining level state).hit = some triple := by
  cases found : (attempt compress encode first rounds remaining level state).hit with
  | some triple => exact ⟨triple, rfl⟩
  | none => exact False.elim ((attempt_failure_iff compress encode injective first rounds remaining level state).mp found overlap)

theorem build_total_on_intersections (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels level : Nat) (initial : State)
    (covered : ∀ remaining < levels, ∀ current, level ≤ current → current < level + levels →
      ∀ state, Intersection compress first rounds remaining current state) :
    ∃ report, build compress encode first rounds levels level initial = some report ∧
      Invariant compress initial first rounds levels report := by
  induction levels generalizing level initial with
  | zero =>
      refine ⟨⟨[], initial, 0⟩, rfl, ?_⟩
      exact build_sound compress encode injective first rounds 0 level initial _ rfl
  | succ levels ih =>
      obtain ⟨triple, hit⟩ := attempt_completes compress encode injective first rounds levels level initial
        (covered levels (by omega) level (by omega) (by omega) initial)
      rcases triple with ⟨short, tail, output⟩
      obtain ⟨rest, built, _⟩ := ih (level + 1) output (by
        intro remaining bound current lower upper state
        exact covered remaining (by omega) current (by omega) (by omega) state)
      let report : Report State := ⟨([short], dummy levels level ++ [tail]) :: rest.stages,
        rest.state, (dummy levels level).length +
          (attempt compress encode first rounds levels level initial).calls + rest.calls⟩
      have returned : build compress encode first rounds (levels + 1) level initial = some report := by
        simp only [build, hit, built, report]
      exact ⟨report, returned, build_sound compress encode injective first rounds _ level initial report returned⟩

end Cryptopals.CollisionExpandableController
