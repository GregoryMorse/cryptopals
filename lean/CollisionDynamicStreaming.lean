import CollisionDynamicBuild

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDynamicStreaming

open CollisionJouxController CollisionDynamicDiamond CollisionDiamondMerge CollisionDiamondController

variable {State : Type} [DecidableEq State]

def round (population stride task index : Nat) (current : List State) : List (State × Block) :=
  List.ofFn fun slot : Fin current.length => (current[slot.val], CollisionCounterEncoding.block 192
    (CollisionReliabilityController.freshCounter population stride task index slot.val))

/-- A specification list only. The executable loop below constructs one
round at a time and stops before constructing another if all lines matched. -/
def pending (population stride task : Nat) (current : List State) : Nat → Nat → List (State × Block)
  | 0, _ => []
  | count + 1, index => round population stride task index current ++ pending population stride task current count (index + 1)

omit [DecidableEq State] in
theorem pending_flatMap (population stride task : Nat) (current : List State) (count index : Nat) :
    pending population stride task current count index =
      (List.range count).flatMap (fun offset => round population stride task (index + offset) current) := by
  induction count generalizing index with
  | zero => rfl
  | succ count ih =>
      simp only [pending, List.range_succ_eq_map, List.flatMap_cons, List.flatMap_map, Nat.add_zero, ih]
      congr 1
      apply congrArg (fun function : Nat → List (State × Block) => (List.range count).flatMap function)
      funext offset
      congr 1
      omega

theorem drive_append (compress : State → Block → State) (first second : List (State × Block)) (work : Work State) :
    drive compress (first ++ second) work = drive compress second (drive compress first work) := by
  induction first generalizing work with
  | nil => rfl
  | cons query rest ih => simpa only [List.cons_append, drive] using ih (step compress query.1 query.2 work)

theorem drive_empty (compress : State → Block → State) (queries : List (State × Block)) (work : Work State)
    (empty : work.active = []) : drive compress queries work = work := by
  induction queries with
  | nil => rfl
  | cons query rest ih =>
      rw [drive, inactive_step compress query.1 query.2 work (by simp only [empty, List.not_mem_nil, not_false_eq_true])]
      exact ih

def loop (compress : State → Block → State) (population stride task : Nat) (current : List State) : Nat → Nat → Work State → Work State
  | 0, _, work => work
  | count + 1, index, work =>
      if work.active = [] then work
      else loop compress population stride task current count (index + 1)
        (drive compress (round population stride task index current) work)

theorem loop_equivalent (compress : State → Block → State) (population stride task : Nat) (current : List State)
    (count index : Nat) (work : Work State) :
    loop compress population stride task current count index work =
      drive compress (pending population stride task current count index) work := by
  induction count generalizing index work with
  | zero => rfl
  | succ count ih =>
      by_cases empty : work.active = []
      · simp only [loop, ite_eq_left empty]
        exact (drive_empty compress _ work empty).symm
      · simp only [loop, ite_eq_right empty, pending, drive_append, ih]

def level (compress : State → Block → State) (population stride task rounds : Nat) (current : List State) : Work State :=
  loop compress population stride task current rounds 0 (start current)

theorem level_equivalent (compress : State → Block → State) (population stride task rounds : Nat) (current : List State) :
    level compress population stride task rounds current = CollisionDynamicDiamond.level compress population stride task rounds current := by
  rw [level, loop_equivalent, pending_flatMap]
  simp only [Nat.zero_add, round, CollisionDynamicDiamond.level, queries]

def merge (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) : CollisionReliabilityController.Report (Level State) :=
  if CollisionDynamicBuild.Admitted population stride task current then
    let pool := level compress population stride task (min stride (perLine current.length)) current
    ⟨if pool.active = [] then (CollisionDynamicBuild.canonicalize pool.edges current).map (fun ordered => ⟨pool.parents, ordered⟩) else none,
      pool.calls⟩
  else ⟨none, 0⟩

theorem merge_equivalent (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (task : Nat) (current : List State) :
    merge compress population stride perLine task current = CollisionDynamicBuild.merge compress population stride perLine task current := by
  simp only [merge, CollisionDynamicBuild.merge, level_equivalent]

def build (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat) :
    Nat → Nat → List State → CollisionReliabilityController.Report (Diamond State)
  | 0, _, [root] => ⟨some ⟨root, []⟩, 0⟩
  | 0, _, _ => ⟨none, 0⟩
  | depth + 1, task, current =>
      let matched := merge compress population stride perLine task current
      match matched.outcome with
      | none => ⟨none, matched.calls⟩
      | some next =>
          let following := build compress population stride perLine depth (task + 1) next.parents
          ⟨following.outcome.map (fun diamond => ⟨diamond.root, next :: diamond.levels⟩), matched.calls + following.calls⟩

theorem build_equivalent (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (depth task : Nat) (current : List State) :
    build compress population stride perLine depth task current = CollisionDynamicBuild.build compress population stride perLine depth task current := by
  induction depth generalizing task current with
  | zero => cases current with
      | nil => rfl
      | cons root rest => cases rest <;> rfl
  | succ depth ih =>
      simp only [build, CollisionDynamicBuild.build, merge_equivalent, ih]
      rfl

theorem build_certified (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (depth task : Nat) (current : List State) (diamond : Diamond State)
    (returned : (build compress population stride perLine depth task current).outcome = some diamond) :
    diamond.levels.length = depth ∧ Certified compress current diamond.levels diamond.root := by
  exact CollisionDynamicBuild.build_certified compress population stride perLine depth task current diamond
    (by simpa only [build_equivalent] using returned)

theorem build_work_price (compress : State → Block → State) (population stride : Nat) (perLine : Nat → Nat)
    (depth task : Nat) (current : List State) :
    (build compress population stride perLine depth task current).calls ≤ CollisionDynamicBuild.price stride perLine depth current.length := by
  simpa only [build_equivalent] using CollisionDynamicBuild.build_work_price compress population stride perLine depth task current

end Cryptopals.CollisionDynamicStreaming
