import CollisionHerdingPublic
import CollisionExpandablePublic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionConstructionStorage

open CollisionJouxController

theorem uniform_sum {Value : Type} (values : List Value) (amount : Value → Nat) (width : Nat)
    (equal : ∀ value ∈ values, amount value = width) :
    (values.map amount).sum = values.length * width := by
  induction values with
  | nil => simp
  | cons value rest ih =>
      have head := equal value (by simp)
      have tail := ih (fun item member => equal item (List.mem_cons_of_mem _ member))
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.succ_mul]
      rw [head, tail, Nat.add_comm]

theorem pair_payload_bytes (pairs : List (Block × Block))
    (widths : ∀ pair ∈ pairs, pair.1.length = 16 ∧ pair.2.length = 16) :
    (pairs.map fun pair => pair.1.length + pair.2.length).sum = pairs.length * 32 :=
  uniform_sum pairs _ 32 (fun pair member => by rw [(widths pair member).1, (widths pair member).2])

theorem source_cascade_materialized_bytes
    (f : CollisionCascadePublic.Small → Block → CollisionCascadePublic.Small)
    (g : CollisionCascadePublic.Large → Block → CollisionCascadePublic.Large)
    (fInitial : CollisionCascadePublic.Small) (gInitial : CollisionCascadePublic.Large)
    (report : CollisionCascadeController.Report CollisionCascadePublic.Small CollisionCascadePublic.Large)
    (returned : CollisionCascadePublic.solve f g fInitial gInitial = some report) :
    ((CollisionByteMessages.materialize report.construction.pairs).map fun message => message.flatten.length).sum =
      2 ^ report.construction.pairs.length * (16 * report.construction.pairs.length) := by
  obtain ⟨count, _, sizes⟩ := CollisionCascadePublic.source_materialized_messages f g fInitial gInitial report returned
  have total := uniform_sum ((CollisionByteMessages.materialize report.construction.pairs).map List.flatten)
    List.length (16 * report.construction.pairs.length) sizes
  simpa only [List.map_map, Function.comp_def, count] using total

theorem stage_payload_bytes (stages : List (List Block × List Block))
    (widths : ∀ stage ∈ stages, CollisionByteMessages.UniformWidth 16 stage.1 ∧
      CollisionByteMessages.UniformWidth 16 stage.2) :
    (stages.map fun stage => stage.1.flatten.length + stage.2.flatten.length).sum =
      (stages.map fun stage => stage.1.length + stage.2.length).sum * 16 := by
  induction stages with
  | nil => simp
  | cons stage rest ih =>
      have head := widths stage (by simp)
      have tail := ih (fun value member => widths value (List.mem_cons_of_mem _ member))
      simp only [List.map_cons, List.sum_cons]
      rw [CollisionByteMessages.flatten_length 16 stage.1 head.1,
        CollisionByteMessages.flatten_length 16 stage.2 head.2, tail, Nat.add_mul, Nat.add_mul]

theorem source_expandable_payload_bytes {State : Type} [DecidableEq State]
    (compress : State → Block → State) (encode : State → Nat) (injective : Function.Injective encode)
    (first rounds levels : Nat) (initial : State) (report : CollisionExpandableController.Report State)
    (built : CollisionExpandableController.build compress encode first rounds levels 0 initial = some report) :
    (report.stages.map fun stage => stage.1.flatten.length + stage.2.flatten.length).sum + 16 =
      (2 * levels + 2 ^ levels) * 16 := by
  have valid := CollisionExpandableController.build_sound compress encode injective first rounds levels 0 initial report built
  have blocks := CollisionExpandablePublic.generated_block_storage compress encode injective first rounds levels initial report built
  rw [stage_payload_bytes report.stages valid.2.2.2.2.2]
  have scaled := congrArg (fun amount => amount * 16) blocks
  simpa only [Nat.add_mul, Nat.one_mul] using scaled

theorem certified_edge_widths {State : Type} (compress : State → Block → State)
    (current : List State) (levels : List (CollisionDiamondMerge.Level State)) (root : State)
    (valid : CollisionDiamondController.Certified compress current levels root) :
    ∀ level ∈ levels, ∀ edge ∈ level.edges, edge.2.1.length = 16 := by
  induction levels generalizing current with
  | nil => simp
  | cons level rest ih =>
      obtain ⟨head, tail⟩ := valid
      have after := ih level.parents tail
      intro value member edge edgeIn
      rcases List.mem_cons.mp member with rfl | later
      · exact (head.2.2.2.2 edge edgeIn).2.1
      · exact after value later edge edgeIn

theorem source_diamond_payload_bytes (compress : CollisionHerdingPublic.HashState → Block → CollisionHerdingPublic.HashState)
    (depth : Nat) (diamond : CollisionDiamondController.Diamond CollisionHerdingPublic.HashState)
    (built : (CollisionHerdingPublic.build compress depth).outcome = .ok diamond) :
    (diamond.levels.map fun level => (level.edges.map fun edge => edge.2.1.length).sum).sum + 32 =
      2 ^ (depth + 1) * 16 := by
  have valid := (CollisionHerdingPublic.source_build_certified compress depth diamond built).2.2
  have widths := certified_edge_widths compress (CollisionHerdingPublic.leaves depth) diamond.levels diamond.root valid
  have sumBytes : ∀ levels : List (CollisionDiamondMerge.Level CollisionHerdingPublic.HashState),
      (∀ level ∈ levels, ∀ edge ∈ level.edges, edge.2.1.length = 16) →
      (levels.map fun level => (level.edges.map fun edge => edge.2.1.length).sum).sum =
        (levels.map fun level => level.edges.length).sum * 16 := by
    intro levels equal
    induction levels with
    | nil => simp
    | cons level rest ih =>
        have first := uniform_sum level.edges (fun edge => edge.2.1.length) 16 (equal level (by simp))
        have later := ih (fun value member => equal value (List.mem_cons_of_mem _ member))
        simp only [List.map_cons, List.sum_cons]
        rw [first, later, Nat.add_mul]
  rw [sumBytes diamond.levels widths]
  have scaled := congrArg (fun amount => amount * 16) (CollisionHerdingPublic.source_sparse_storage compress depth diamond built)
  simpa only [Nat.add_mul] using scaled

/-- Logical named array slots: saved dense levels, the temporary parent
bitmap and one cross-search cache. This is not a CLR/Python heap-RAM bound. -/
theorem logical_diamond_array_slots (depth states : Nat) :
    depth * states + states + states = (depth + 2) * states := by
  rw [Nat.add_mul]
  omega

end Cryptopals.CollisionConstructionStorage
