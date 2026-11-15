import CollisionCrossController
import CollisionExpandableController
import Mathlib.Data.List.Induction

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDiamondMerge

open CollisionJouxController

variable {State : Type} [DecidableEq State]

inductive Failure where
  | shape | collision | duplicateParent
deriving DecidableEq, Repr

structure Run (Value : Type) where
  outcome : Except Failure Value
  calls : Nat

structure Level (State : Type) where
  parents : List State
  edges : List (State × (Block × State))

def attempt (compress : State → Block → State) (encode : State → Nat)
    (first rounds level : Nat) (left right : State) :=
  CollisionCrossController.batches (compress left) (compress right) encode
    (fun count => CollisionExpandableController.counters (BitVec.ofNat 8 (32 + level)) count)
    (fun count => CollisionExpandableController.counters (BitVec.ofNat 8 (32 + level) ^^^ 128) count)
    (CollisionSearchSchedule.budgets first rounds)

theorem attempt_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds level : Nat) (left right : State) :
    (attempt compress encode first rounds level left right).calls ≤
      CollisionSearchSchedule.completeBatchCap first rounds := by
  apply CollisionCrossController.doubling_work_bound _ _ _ injective
  intro count _
  exact ⟨CollisionExpandableController.counters_length _ _, CollisionExpandableController.counters_length _ _⟩

theorem attempt_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds level : Nat) (left right : State)
    (leftBlock rightBlock : Block) (parent : State)
    (found : (attempt compress encode first rounds level left right).hit = some (leftBlock, rightBlock, parent)) :
    compress left leftBlock = parent ∧ compress right rightBlock = parent ∧
      leftBlock.length = 16 ∧ rightBlock.length = 16 := by
  obtain ⟨count, _, localHit⟩ := CollisionCrossController.batches_origin _ _ _ _ _ _ _ found
  obtain ⟨leftIn, rightIn, leftOutput, rightOutput⟩ :=
    CollisionCrossController.search_sound _ _ encode injective _ _ leftBlock rightBlock parent localHit
  exact ⟨leftOutput, rightOutput, CollisionExpandableController.counters_width _ _ leftBlock leftIn,
    CollisionExpandableController.counters_width _ _ rightBlock rightIn⟩

/-- The source pairs states in order, rejects a reused parent and stores
both edges. Work is retained on failures as well as successful returns. -/
def merge (compress : State → Block → State) (encode : State → Nat) (first rounds level : Nat) :
    List State → List State → Run (Level State)
  | [], _ => ⟨.ok ⟨[], []⟩, 0⟩
  | [_], _ => ⟨.error .shape, 0⟩
  | left :: right :: rest, seen =>
      let collision := attempt compress encode first rounds level left right
      match collision.hit with
      | none => ⟨.error .collision, collision.calls⟩
      | some (leftBlock, rightBlock, parent) =>
          if parent ∈ seen then ⟨.error .duplicateParent, collision.calls⟩
          else
            let following := merge compress encode first rounds level rest (parent :: seen)
            ⟨following.outcome.map fun output =>
                ⟨parent :: output.parents, (left, leftBlock, parent) :: (right, rightBlock, parent) :: output.edges⟩,
              collision.calls + following.calls⟩

omit [DecidableEq State] in
def Invariant (compress : State → Block → State) (current seen : List State) (output : Level State) : Prop :=
  output.parents.Nodup ∧ (∀ parent ∈ output.parents, parent ∉ seen) ∧
  output.edges.map Prod.fst = current ∧ 2 * output.parents.length = current.length ∧
  ∀ edge ∈ output.edges, compress edge.1 edge.2.1 = edge.2.2 ∧
    edge.2.1.length = 16 ∧ edge.2.2 ∈ output.parents

theorem merge_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds level : Nat) (current seen : List State)
    (output : Level State)
    (returned : (merge compress encode first rounds level current seen).outcome = .ok output) :
    Invariant compress current seen output := by
  induction current using List.twoStepInduction generalizing seen output with
  | nil =>
      simp only [merge, Except.ok.injEq] at returned
      subst output
      simp [Invariant]
  | singleton state => simp [merge] at returned
  | cons_cons left right rest ih =>
      cases hit : (attempt compress encode first rounds level left right).hit with
      | none => simp [merge, hit] at returned
      | some triple =>
          rcases triple with ⟨leftBlock, rightBlock, parent⟩
          by_cases duplicate : parent ∈ seen
          · simp [merge, hit, duplicate] at returned
          · cases tail : (merge compress encode first rounds level rest (parent :: seen)).outcome with
            | error failure => simp [merge, hit, duplicate, tail, Except.map] at returned
            | ok following =>
                simp only [merge, hit, ite_eq_right duplicate, tail, Except.map, Except.ok.injEq] at returned
                subst output
                obtain ⟨unique, fresh, keys, count, valid⟩ := ih (parent :: seen) following tail
                obtain ⟨leftOutput, rightOutput, leftWidth, rightWidth⟩ :=
                  attempt_sound compress encode injective first rounds level left right leftBlock rightBlock parent hit
                refine ⟨List.nodup_cons.mpr ⟨?_, unique⟩, ?_, ?_, ?_, ?_⟩
                · intro member
                  exact fresh parent member (by simp)
                · intro value member
                  rcases List.mem_cons.mp member with rfl | later
                  · exact duplicate
                  · intro old
                    exact fresh value later (List.mem_cons_of_mem _ old)
                · simp only [List.map_cons, keys]
                · simp only [List.length_cons]
                  omega
                · intro edge member
                  rcases List.mem_cons.mp member with rfl | later
                  · exact ⟨leftOutput, leftWidth, by simp⟩
                  · rcases List.mem_cons.mp later with rfl | last
                    · exact ⟨rightOutput, rightWidth, by simp⟩
                    · obtain ⟨edgeOutput, width, inParents⟩ := valid edge last
                      exact ⟨edgeOutput, width, List.mem_cons_of_mem _ inParents⟩

theorem merge_work_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds level : Nat) (current seen : List State) :
    (merge compress encode first rounds level current seen).calls ≤
      (current.length / 2) * CollisionSearchSchedule.completeBatchCap first rounds := by
  induction current using List.twoStepInduction generalizing seen with
  | nil => simp [merge]
  | singleton state => simp [merge]
  | cons_cons left right rest ih =>
      have firstBound := attempt_bound compress encode injective first rounds level left right
      have count : (left :: right :: rest).length / 2 = rest.length / 2 + 1 := by simp; omega
      rw [count, Nat.add_mul, Nat.one_mul]
      cases hit : (attempt compress encode first rounds level left right).hit with
      | none => simp only [merge, hit]; omega
      | some triple =>
          rcases triple with ⟨leftBlock, rightBlock, parent⟩
          by_cases duplicate : parent ∈ seen
          · simp only [merge, hit, ite_eq_left duplicate]; omega
          · have later := ih (parent :: seen)
            simp only [merge, hit, ite_eq_right duplicate]
            omega

end Cryptopals.CollisionDiamondMerge
