import CollisionDiamondMerge
import CollisionTargetCache

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionDiamondEdges

open CollisionJouxController CollisionDiamondMerge

variable {State : Type} [DecidableEq State]

def history (level : Level State) := level.edges.map fun edge => (edge.2, edge.1)

def table (encode : State → Nat) (level : Level State) : Nat → Option (Block × State) :=
  CollisionTargetCache.buildLast (fun _ => none) (level.edges.map fun edge => (edge.2, encode edge.1))

theorem read_equivalent (encode : State → Nat) (injective : Function.Injective encode)
    (level : Level State) (state : State) :
    table encode level (encode state) = FiniteCrossSearch.lookup state (history level).reverse := by
  have equal := CollisionTargetCache.indexed_last_lookup encode injective (history level) state
  simpa only [table, history, List.map_map, Function.comp_def] using equal

theorem read_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (current seen : List State) (level : Level State)
    (valid : Invariant compress current seen level) (state : State) (block : Block) (parent : State)
    (found : table encode level (encode state) = some (block, parent)) :
    state ∈ current ∧ compress state block = parent ∧ block.length = 16 ∧ parent ∈ level.parents := by
  rw [read_equivalent encode injective] at found
  have member := FiniteCrossSearch.lookup_sound state (history level).reverse (block, parent) found
  obtain ⟨edge, edgeIn, equal⟩ := List.mem_map.mp (List.mem_reverse.mp member)
  change (edge.2, edge.1) = ((block, parent), state) at equal
  obtain ⟨valueEqual, stateEqual⟩ := Prod.mk.inj equal
  have semantic := valid.2.2.2.2 edge edgeIn
  refine ⟨?_, ?_⟩
  · rw [← valid.2.2.1]
    exact List.mem_map.mpr ⟨edge, edgeIn, stateEqual⟩
  · simpa only [stateEqual, valueEqual] using semantic

theorem read_total (encode : State → Nat) (injective : Function.Injective encode)
    (current : List State) (level : Level State) (keys : level.edges.map Prod.fst = current)
    (state : State) (member : state ∈ current) :
    ∃ edge, table encode level (encode state) = some edge := by
  cases found : table encode level (encode state) with
  | some edge => exact ⟨edge, rfl⟩
  | none =>
      rw [read_equivalent encode injective] at found
      rw [← keys] at member
      obtain ⟨edge, edgeIn, equal⟩ := List.mem_map.mp member
      have cached : (edge.2, state) ∈ history level :=
        List.mem_map.mpr ⟨edge, edgeIn, Prod.ext rfl equal⟩
      exact False.elim ((FiniteCrossSearch.lookup_none state (history level).reverse).mp found
        _ (List.mem_reverse.mpr cached) rfl)

theorem read_none_iff (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (current seen : List State) (level : Level State)
    (valid : Invariant compress current seen level) (state : State) :
    table encode level (encode state) = none ↔ state ∉ current := by
  constructor
  · intro absent member
    obtain ⟨edge, found⟩ := read_total encode injective current level valid.2.2.1 state member
    rw [absent] at found
    cases found
  · intro outside
    cases found : table encode level (encode state) with
    | none => rfl
    | some edge =>
        exact False.elim (outside (read_sound compress encode injective current seen level valid state edge.1 edge.2 found).1)

omit [DecidableEq State] in
theorem physical_keys_unique (encode : State → Nat) (injective : Function.Injective encode)
    (current : List State) (distinct : current.Nodup) (level : Level State)
    (keys : level.edges.map Prod.fst = current) :
    (level.edges.map fun edge => encode edge.1).Nodup := by
  have same := congrArg (List.map encode) keys
  simp only [List.map_map, Function.comp_def] at same
  rw [same]
  exact distinct.map injective

omit [DecidableEq State] in
theorem edge_count (current : List State) (level : Level State) (keys : level.edges.map Prod.fst = current) :
    level.edges.length = current.length := by
  have count := congrArg List.length keys
  simpa only [List.length_map] using count

omit [DecidableEq State] in
theorem physical_keys_bounded (encode : State → Nat) (states : Nat)
    (bounded : ∀ state, encode state < states) (level : Level State) :
    ∀ key ∈ level.edges.map (fun edge => encode edge.1), key < states := by
  intro key member
  obtain ⟨edge, _, rfl⟩ := List.mem_map.mp member
  exact bounded edge.1

end Cryptopals.CollisionDiamondEdges
