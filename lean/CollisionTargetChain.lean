import CollisionTargetCache
import Solution7_52

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionTargetChain

variable {State Block : Type}

structure Report (State : Type) where
  table : Nat → Option Nat
  state : State
  calls : Nat

def entries (compress : State → Block → State) (minimum : Nat) :
    Nat → State → List Block → List (Nat × State)
  | _, _, [] => []
  | index, state, block :: rest =>
      let output := compress state block
      let following := entries compress minimum (index + 1) output rest
      if minimum < index + 1 then (index + 1, output) :: following else following

/-- The source's single rolling preprocessing pass, with last-write-wins
indices. Only the first L-1 target blocks are supplied to this loop. -/
def walk (compress : State → Block → State) (encode : State → Nat) (minimum : Nat) :
    Nat → State → (Nat → Option Nat) → List Block → Report State
  | _, state, table, [] => ⟨table, state, 0⟩
  | index, state, table, block :: rest =>
      let output := compress state block
      let nextTable := if minimum < index + 1 then
          CollisionCacheRepresentation.overwrite table (encode output) (index + 1) else table
      let following := walk compress encode minimum (index + 1) output nextTable rest
      ⟨following.table, following.state, following.calls + 1⟩

theorem walk_calls (compress : State → Block → State) (encode : State → Nat) (minimum index : Nat)
    (state : State) (table : Nat → Option Nat) (blocks : List Block) :
    (walk compress encode minimum index state table blocks).calls = blocks.length := by
  induction blocks generalizing index state table with
  | nil => rfl
  | cons block rest ih => simp only [walk, List.length_cons, ih]

theorem walk_state (compress : State → Block → State) (encode : State → Nat) (minimum index : Nat)
    (state : State) (table : Nat → Option Nat) (blocks : List Block) :
    (walk compress encode minimum index state table blocks).state = Joux.iterate compress state blocks := by
  induction blocks generalizing index state table with
  | nil => rfl
  | cons block rest ih => simp only [walk, ih, Joux.iterate, List.foldl_cons]

theorem walk_table (compress : State → Block → State) (encode : State → Nat) (minimum index : Nat)
    (state : State) (table : Nat → Option Nat) (blocks : List Block) :
    (walk compress encode minimum index state table blocks).table =
      CollisionTargetCache.buildLast table
        ((entries compress minimum index state blocks).map fun entry => (entry.1, encode entry.2)) := by
  induction blocks generalizing index state table with
  | nil => rfl
  | cons block rest ih =>
      simp only [walk, ih]
      by_cases keep : minimum < index + 1 <;>
        simp [entries, keep, CollisionTargetCache.buildLast]

theorem entries_sound (compress : State → Block → State) (minimum index : Nat)
    (state : State) (blocks : List Block) (entry : Nat × State)
    (member : entry ∈ entries compress minimum index state blocks) :
    minimum < entry.1 ∧ index < entry.1 ∧ entry.1 ≤ index + blocks.length ∧
      entry.2 = Joux.iterate compress state (blocks.take (entry.1 - index)) := by
  induction blocks generalizing index state with
  | nil => simp [entries] at member
  | cons block rest ih =>
      have tailSound : entry ∈ entries compress minimum (index + 1) (compress state block) rest →
          minimum < entry.1 ∧ index < entry.1 ∧ entry.1 ≤ index + (block :: rest).length ∧
            entry.2 = Joux.iterate compress state ((block :: rest).take (entry.1 - index)) := by
        intro later
        obtain ⟨lower, after, upper, output⟩ := ih (index + 1) (compress state block) later
        refine ⟨lower, by omega, by simp only [List.length_cons]; omega, ?_⟩
        have shift : entry.1 - index = (entry.1 - (index + 1)) + 1 := by omega
        rw [shift, List.take_succ_cons]
        exact output
      by_cases keep : minimum < index + 1
      · simp only [entries, ite_eq_left keep, List.mem_cons] at member
        rcases member with rfl | later
        · refine ⟨keep, by omega, by simp, ?_⟩
          simp [Joux.iterate]
        · exact tailSound later
      · apply tailSound
        simpa only [entries, ite_eq_right keep] using member

theorem entries_complete (compress : State → Block → State) (minimum index : Nat)
    (state : State) (blocks : List Block) (wanted : Nat)
    (inside : index < wanted ∧ wanted ≤ index + blocks.length) (kept : minimum < wanted) :
    (wanted, Joux.iterate compress state (blocks.take (wanted - index))) ∈
      entries compress minimum index state blocks := by
  induction blocks generalizing index state with
  | nil => simp only [List.length_nil] at inside; omega
  | cons block rest ih =>
      by_cases first : wanted = index + 1
      · subst wanted
        simp [entries, kept, Joux.iterate]
      · have after : index + 1 < wanted := by omega
        have upper : wanted ≤ index + 1 + rest.length := by simp only [List.length_cons] at inside; omega
        have later := ih (index + 1) (compress state block) ⟨after, upper⟩
        have shift : wanted - index = (wanted - (index + 1)) + 1 := by omega
        rw [shift, List.take_succ_cons]
        change (wanted, Joux.iterate compress (compress state block) _) ∈ _
        by_cases keep : minimum < index + 1 <;> simp [entries, keep, later]

def prepare (compress : State → Block → State) (encode : State → Nat)
    (minimum : Nat) (initial : State) (target : List Block) : Report State :=
  walk compress encode minimum 0 initial (fun _ => none) target.dropLast

def targetEntries (compress : State → Block → State) (minimum : Nat)
    (initial : State) (target : List Block) := entries compress minimum 0 initial target.dropLast

theorem prepare_calls (compress : State → Block → State) (encode : State → Nat)
    (minimum : Nat) (initial : State) (target : List Block) :
    (prepare compress encode minimum initial target).calls = target.length - 1 := by
  rw [prepare, walk_calls, List.length_dropLast]

theorem prepare_lookup [DecidableEq State] (compress : State → Block → State)
    (encode : State → Nat) (injective : Function.Injective encode)
    (minimum : Nat) (initial : State) (target : List Block) (state : State) :
    (prepare compress encode minimum initial target).table (encode state) =
      FiniteCrossSearch.lookup state (targetEntries compress minimum initial target).reverse := by
  rw [prepare, walk_table]
  exact CollisionTargetCache.indexed_last_lookup encode injective _ state

theorem target_entry_iff (compress : State → Block → State) (minimum : Nat)
    (initial : State) (target : List Block) (index : Nat) (state : State) :
    (index, state) ∈ targetEntries compress minimum initial target ↔
      minimum < index ∧ index < target.length ∧
        state = Joux.iterate compress initial (target.take index) := by
  constructor
  · intro member
    obtain ⟨kept, lower, upper, output⟩ := entries_sound compress minimum 0 initial target.dropLast (index, state) member
    simp only [Nat.zero_add, List.length_dropLast, Nat.sub_zero] at lower upper output
    have beforeLast : index ≤ target.length - 1 := upper
    refine ⟨kept, by omega, ?_⟩
    rw [List.dropLast_eq_take, List.take_take, Nat.min_eq_left beforeLast] at output
    exact output
  · rintro ⟨kept, upper, rfl⟩
    have beforeLast : index ≤ target.length - 1 := by omega
    have member := entries_complete compress minimum 0 initial target.dropLast index
      ⟨by omega, by simpa using beforeLast⟩ kept
    simpa only [targetEntries, Nat.sub_zero, List.dropLast_eq_take, List.take_take, Nat.min_eq_left beforeLast] using member

theorem empty_targets (compress : State → Block → State) (minimum : Nat)
    (initial : State) (target : List Block) (short : target.length ≤ minimum + 1) :
    targetEntries compress minimum initial target = [] := by
  apply List.eq_nil_iff_forall_not_mem.mpr
  intro entry member
  obtain ⟨kept, before, _⟩ := (target_entry_iff compress minimum initial target entry.1 entry.2).mp member
  omega

end Cryptopals.CollisionTargetChain
