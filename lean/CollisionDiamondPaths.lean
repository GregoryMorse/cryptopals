import CollisionDiamondController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDiamondPaths

open CollisionJouxController CollisionDiamondMerge CollisionDiamondController

variable {State : Type} [DecidableEq State]

/-- Read the saved edge at each level; do not recompress any saved block. -/
def read (encode : State → Nat) : List (Level State) → State → Option (List Block × State)
  | [], state => some ([], state)
  | level :: rest, state =>
      match CollisionDiamondEdges.table encode level (encode state) with
      | none => none
      | some (block, parent) =>
          (read encode rest parent).map fun result => (block :: result.1, result.2)

omit [DecidableEq State] in
theorem read_length (encode : State → Nat) (levels : List (Level State)) (leaf : State)
    (path : List Block) (last : State) (found : read encode levels leaf = some (path, last)) :
    path.length = levels.length := by
  induction levels generalizing leaf path last with
  | nil =>
      simp only [read, Option.some.injEq, Prod.mk.injEq] at found
      rw [← found.1]
      rfl
  | cons level rest ih =>
      cases saved : CollisionDiamondEdges.table encode level (encode leaf) with
      | none => simp [read, saved] at found
      | some edge =>
          cases following : read encode rest edge.2 with
          | none => simp [read, saved, following] at found
          | some pair =>
              simp only [read, saved, following, Option.map_some, Option.some.injEq, Prod.mk.injEq] at found
              obtain ⟨rfl, rfl⟩ := found
              exact congrArg Nat.succ (ih edge.2 pair.1 pair.2 following)

theorem certified_path (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (current : List State) (levels : List (Level State)) (root : State)
    (certified : Certified compress current levels root) (leaf : State) (member : leaf ∈ current) :
    ∃ path, read encode levels leaf = some (path, root) ∧ path.length = levels.length ∧
      CollisionByteMessages.UniformWidth 16 path ∧ Joux.iterate compress leaf path = root := by
  induction levels generalizing current leaf with
  | nil =>
      have singleton : current = [root] := certified
      have same : leaf = root := by simpa only [singleton, List.mem_singleton] using member
      subst leaf
      exact ⟨[], rfl, rfl, by simp [CollisionByteMessages.UniformWidth], rfl⟩
  | cons level rest ih =>
      obtain ⟨validLevel, validRest⟩ := certified
      obtain ⟨edge, saved⟩ := CollisionDiamondEdges.read_total encode injective current level validLevel.2.2.1 leaf member
      rcases edge with ⟨block, parent⟩
      obtain ⟨_, edgeOutput, blockWidth, inParents⟩ :=
        CollisionDiamondEdges.read_sound compress encode injective current [] level validLevel leaf block parent saved
      obtain ⟨path, found, count, width, reaches⟩ := ih level.parents validRest parent inParents
      refine ⟨block :: path, ?_, by simp [count], ?_, ?_⟩
      · simp only [read, saved, found, Option.map_some]
      · intro value inPath
        rcases List.mem_cons.mp inPath with rfl | later
        · exact blockWidth
        · exact width value later
      · change Joux.iterate compress (compress leaf block) path = root
        rw [edgeOutput]
        exact reaches

theorem generated_path (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (leaves : List State)
    (diamond : Diamond State)
    (built : (CollisionDiamondController.build compress encode first rounds depth level leaves).outcome = .ok diamond)
    (leaf : State) (member : leaf ∈ leaves) :
    ∃ path, read encode diamond.levels leaf = some (path, diamond.root) ∧ path.length = depth ∧
      CollisionByteMessages.UniformWidth 16 path ∧ Joux.iterate compress leaf path = diamond.root := by
  obtain ⟨count, valid⟩ := build_certified compress encode injective first rounds depth level leaves diamond built
  obtain ⟨path, found, length, width, reaches⟩ := certified_path compress encode injective leaves diamond.levels
    diamond.root valid leaf member
  exact ⟨path, found, length.trans count, width, reaches⟩

theorem generated_read_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (leaves : List State)
    (diamond : Diamond State)
    (built : (CollisionDiamondController.build compress encode first rounds depth level leaves).outcome = .ok diamond)
    (leaf : State) (member : leaf ∈ leaves) (path : List Block) (last : State)
    (found : read encode diamond.levels leaf = some (path, last)) :
    last = diamond.root ∧ path.length = depth ∧ CollisionByteMessages.UniformWidth 16 path ∧
      Joux.iterate compress leaf path = diamond.root := by
  obtain ⟨actual, actualRead, count, width, reaches⟩ :=
    generated_path compress encode injective first rounds depth level leaves diamond built leaf member
  have equal := Option.some.inj (actualRead.symm.trans found)
  obtain ⟨rfl, rootEqual⟩ := Prod.mk.inj equal
  exact ⟨rootEqual.symm, count, width, reaches⟩

omit [DecidableEq State] in
theorem certified_physical_keys_unique (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (current : List State) (distinct : current.Nodup)
    (levels : List (Level State)) (root : State) (certified : Certified compress current levels root) :
    ∀ level ∈ levels, (level.edges.map fun edge => encode edge.1).Nodup := by
  induction levels generalizing current with
  | nil => simp
  | cons level rest ih =>
      obtain ⟨valid, following⟩ := certified
      have first := CollisionDiamondEdges.physical_keys_unique encode injective current distinct level valid.2.2.1
      have later := ih level.parents valid.1 following
      intro value member
      rcases List.mem_cons.mp member with rfl | after
      · exact first
      · exact later value after

omit [DecidableEq State] in
theorem certified_sparse_edges (compress : State → Block → State) (current : List State)
    (levels : List (Level State)) (root : State) (certified : Certified compress current levels root)
    (size : current.length = 2 ^ levels.length) :
    (levels.map fun level => level.edges.length).sum = 2 * CollisionConstructionCosts.diamondMerges levels.length := by
  induction levels generalizing current with
  | nil => simp [CollisionConstructionCosts.diamondMerges, CollisionSearchSchedule.budgets]
  | cons level rest ih =>
      obtain ⟨valid, following⟩ := certified
      have count := valid.2.2.2.1
      simp only [List.length_cons, Nat.pow_succ] at size
      have nextSize : level.parents.length = 2 ^ rest.length := by omega
      have later := ih level.parents following nextSize
      have first := CollisionDiamondEdges.edge_count current level valid.2.2.1
      simp only [List.map_cons, List.sum_cons, List.length_cons, merges_succ, first, later]
      omega

omit [DecidableEq State] in
theorem dense_level_slots (levels : List (Level State)) (states : Nat) :
    ((levels.map fun _ => (List.replicate states (none : Option (Block × State))).length).sum) =
      levels.length * states := by
  induction levels with
  | nil => simp
  | cons level rest ih =>
      simp only [List.map_cons, List.sum_cons, List.length_replicate, List.length_cons,
        Nat.succ_mul] at ih ⊢
      rw [ih, Nat.add_comm]

end Cryptopals.CollisionDiamondPaths
