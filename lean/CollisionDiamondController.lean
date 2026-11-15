import CollisionDiamondEdges

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDiamondController

open CollisionJouxController CollisionDiamondMerge

variable {State : Type} [DecidableEq State]

structure Diamond (State : Type) where
  root : State
  levels : List (Level State)

/-- Repeated pairwise levels; the precomputed root and tables do not depend
on the later prefix. Failed merge work is retained in the report. -/
def build (compress : State → Block → State) (encode : State → Nat) (first rounds : Nat) :
    Nat → Nat → List State → Run (Diamond State)
  | 0, _, [root] => ⟨.ok ⟨root, []⟩, 0⟩
  | 0, _, _ => ⟨.error .shape, 0⟩
  | depth + 1, level, current =>
      let merged := merge compress encode first rounds level current []
      match merged.outcome with
      | .error failure => ⟨.error failure, merged.calls⟩
      | .ok next =>
          let following := build compress encode first rounds depth (level + 1) next.parents
          ⟨following.outcome.map (fun diamond => ⟨diamond.root, next :: diamond.levels⟩),
            merged.calls + following.calls⟩

omit [DecidableEq State] in
def Certified (compress : State → Block → State) : List State → List (Level State) → State → Prop
  | current, [], root => current = [root]
  | current, level :: rest, root =>
      Invariant compress current [] level ∧ Certified compress level.parents rest root

theorem build_certified (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (current : List State)
    (diamond : Diamond State)
    (returned : (build compress encode first rounds depth level current).outcome = .ok diamond) :
    diamond.levels.length = depth ∧ Certified compress current diamond.levels diamond.root := by
  induction depth generalizing level current diamond with
  | zero =>
      cases current with
      | nil => simp [build] at returned
      | cons root rest =>
          cases rest with
          | nil =>
              simp only [build, Except.ok.injEq] at returned
              subst diamond
              exact ⟨rfl, rfl⟩
          | cons state tail => simp [build] at returned
  | succ depth ih =>
      cases merged : (merge compress encode first rounds level current []).outcome with
      | error failure => simp [build, merged] at returned
      | ok next =>
          cases built : (build compress encode first rounds depth (level + 1) next.parents).outcome with
          | error failure => simp [build, merged, built, Except.map] at returned
          | ok following =>
              simp only [build, merged, built, Except.map, Except.ok.injEq] at returned
              subst diamond
              obtain ⟨count, valid⟩ := ih (level + 1) next.parents following built
              exact ⟨by simp [count], merge_sound compress encode injective first rounds level current [] next merged, valid⟩

omit [DecidableEq State] in
theorem merges_succ (depth : Nat) :
    CollisionConstructionCosts.diamondMerges (depth + 1) =
      CollisionConstructionCosts.diamondMerges depth + 2 ^ depth := by
  simp [CollisionConstructionCosts.diamondMerges, CollisionSearchSchedule.budgets_succ]

theorem complete_work_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (current : List State)
    (size : current.length = 2 ^ depth) :
    (build compress encode first rounds depth level current).calls ≤
      CollisionConstructionCosts.diamondMerges depth * CollisionSearchSchedule.completeBatchCap first rounds := by
  induction depth generalizing level current with
  | zero =>
      cases current with
      | nil => simp at size
      | cons root rest =>
          have empty : rest = [] := by simpa using size
          subst rest
          simp [build]
  | succ depth ih =>
      have firstBound := merge_work_bound compress encode injective first rounds level current []
      have half : current.length / 2 = 2 ^ depth := by rw [size, Nat.pow_succ]; omega
      rw [half] at firstBound
      rw [merges_succ, Nat.add_mul]
      cases merged : (merge compress encode first rounds level current []).outcome with
      | error failure => simp only [build, merged]; omega
      | ok next =>
          have valid := merge_sound compress encode injective first rounds level current [] next merged
          have nextSize : next.parents.length = 2 ^ depth := by
            have count := valid.2.2.2.1
            rw [size, Nat.pow_succ] at count
            omega
          have later := ih (level + 1) next.parents nextSize
          simp only [build, merged]
          omega

end Cryptopals.CollisionDiamondController
