import CollisionTargetChain
import CollisionExpandableSelection

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionExpandableBridge

open CollisionJouxController

variable {State : Type} [DecidableEq State]

def search (compress : State → Block → State) (encode : State → Nat)
    (levels : Nat) (initial expandable : State) (target : List Block) (candidates : List Block) :=
  CollisionCacheRepresentation.crossScan (compress expandable)
    (fun state => (CollisionTargetChain.prepare compress encode levels initial target).table (encode state)) candidates

theorem search_equivalent (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (levels : Nat) (initial expandable : State)
    (target : List Block) (candidates : List Block) :
    search compress encode levels initial expandable target candidates =
      FiniteCrossSearch.scan (compress expandable)
        (CollisionTargetChain.targetEntries compress levels initial target).reverse candidates := by
  apply CollisionCacheRepresentation.cross_scan_equivalent
  exact CollisionTargetChain.prepare_lookup compress encode injective levels initial target

theorem search_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (levels : Nat) (initial expandable : State)
    (target : List Block) (candidates : List Block) :
    (search compress encode levels initial expandable target candidates).calls ≤ candidates.length := by
  rw [search_equivalent compress encode injective]
  exact FiniteCrossSearch.scan_calls_bound _ _ _

theorem search_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (levels : Nat) (initial expandable : State)
    (target : List Block) (candidates : List Block) (index : Nat) (bridge : Block)
    (found : (search compress encode levels initial expandable target candidates).hit = some (index, bridge)) :
    levels < index ∧ index < target.length ∧ bridge ∈ candidates ∧
      compress expandable bridge = Joux.iterate compress initial (target.take index) := by
  rw [search_equivalent compress encode injective] at found
  obtain ⟨cached, member⟩ := FiniteCrossSearch.scan_sound _ _ _ index bridge found
  have entry := (CollisionTargetChain.target_entry_iff compress levels initial target index
    (compress expandable bridge)).mp (List.mem_reverse.mp cached)
  exact ⟨entry.1, entry.2.1, member, entry.2.2⟩

theorem search_failure_iff (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (levels : Nat) (initial expandable : State)
    (target : List Block) (candidates : List Block) :
    (search compress encode levels initial expandable target candidates).hit = none ↔
      ∀ bridge ∈ candidates, ∀ index, levels < index → index < target.length →
        Joux.iterate compress initial (target.take index) ≠ compress expandable bridge := by
  rw [search_equivalent compress encode injective, FiniteCrossSearch.scan_failure_iff]
  constructor
  · intro separate bridge member index lower upper equal
    have cached := (CollisionTargetChain.target_entry_iff compress levels initial target index
      (Joux.iterate compress initial (target.take index))).mpr ⟨lower, upper, rfl⟩
    exact separate bridge member _ (List.mem_reverse.mpr cached) equal
  · intro separate bridge member entry cached equal
    obtain ⟨lower, upper, output⟩ := (CollisionTargetChain.target_entry_iff compress levels initial target
      entry.1 entry.2).mp (List.mem_reverse.mp cached)
    exact separate bridge member entry.1 lower upper (output.symm.trans equal)

theorem search_completes (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (levels : Nat) (initial expandable : State)
    (target : List Block) (candidates : List Block)
    (overlap : ∃ bridge ∈ candidates, ∃ index, levels < index ∧ index < target.length ∧
      compress expandable bridge = Joux.iterate compress initial (target.take index)) :
    ∃ pair, (search compress encode levels initial expandable target candidates).hit = some pair := by
  cases found : (search compress encode levels initial expandable target candidates).hit with
  | some pair => exact ⟨pair, rfl⟩
  | none =>
      obtain ⟨bridge, member, index, lower, upper, equal⟩ := overlap
      exact False.elim ((search_failure_iff compress encode injective levels initial expandable target candidates).mp found
        bridge member index lower upper equal.symm)

theorem empty_targets_exhaust (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (levels : Nat) (initial expandable : State)
    (target : List Block) (candidates : List Block) (short : target.length ≤ levels + 1) :
    (search compress encode levels initial expandable target candidates).hit = none ∧
    (search compress encode levels initial expandable target candidates).calls = candidates.length := by
  have failed : (search compress encode levels initial expandable target candidates).hit = none := by
    apply (search_failure_iff compress encode injective levels initial expandable target candidates).mpr
    intro bridge member index lower upper
    omega
  refine ⟨failed, ?_⟩
  rw [search_equivalent compress encode injective] at failed ⊢
  exact FiniteCrossSearch.scan_failure_calls _ _ _ failed

def assemble (stages : List (List Block × List Block)) (index : Nat) (bridge : Block) (target : List Block) : List Block :=
  CollisionExpandableSelection.expandTo stages (index - 1) ++ [bridge] ++ target.drop index

theorem assembly_correct (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels level : Nat) (initial : State)
    (report : CollisionExpandableController.Report State)
    (built : CollisionExpandableController.build compress encode first rounds levels level initial = some report)
    (target : List Block) (candidates : List Block) (index : Nat) (bridge : Block)
    (found : (search compress encode levels initial report.state target candidates).hit = some (index, bridge))
    (envelope : target.length ≤ levels + 2 ^ levels + 1) (pad : Nat → List Block) :
    (assemble report.stages index bridge target).length = target.length ∧
    Joux.iterate compress initial
        (assemble report.stages index bridge target ++ pad (assemble report.stages index bridge target).length) =
      Joux.iterate compress initial (target ++ pad target.length) := by
  obtain ⟨lower, upper, _, bridgeHit⟩ := search_sound compress encode injective levels initial report.state target candidates index bridge found
  have inside : levels ≤ index - 1 ∧ index - 1 < levels + 2 ^ levels := by omega
  obtain ⟨prefixLength, prefixState⟩ := CollisionExpandableSelection.generated_expand_to compress encode injective
    first rounds levels level (index - 1) initial report built inside
  have totalLength : (assemble report.stages index bridge target).length = target.length := by
    simp only [assemble, List.length_append, List.length_cons, List.length_nil, List.length_drop, prefixLength]
    omega
  refine ⟨totalLength, ?_⟩
  have equal := ExpandableFull.equal_length_second_preimage compress pad initial report.state
    (CollisionExpandableSelection.expandTo report.stages (index - 1)) (target.take index) (target.drop index)
    bridge prefixState bridgeHit (by simpa only [assemble, List.take_append_drop] using totalLength)
  simpa only [List.take_append_drop, assemble] using equal

omit [DecidableEq State] in
theorem selected_width (stages : List (List Block × List Block)) (choices : List Bool)
    (sized : ∀ stage ∈ stages, CollisionByteMessages.UniformWidth 16 stage.1 ∧
      CollisionByteMessages.UniformWidth 16 stage.2) :
    CollisionByteMessages.UniformWidth 16 (ExpandableFull.selected stages choices) := by
  induction stages generalizing choices with
  | nil => simp [ExpandableFull.selected, CollisionByteMessages.UniformWidth]
  | cons stage rest ih =>
      cases choices with
      | nil => simp [ExpandableFull.selected, CollisionByteMessages.UniformWidth]
      | cons choice choices =>
          have head := sized stage (by simp)
          have tail := ih choices (fun value member => sized value (List.mem_cons_of_mem _ member))
          intro block member
          simp only [ExpandableFull.selected, List.mem_append] at member
          rcases member with first | later
          · cases choice
            · exact head.1 block first
            · exact head.2 block first
          · exact tail block later

theorem assembly_width (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds levels level : Nat) (initial : State)
    (report : CollisionExpandableController.Report State)
    (built : CollisionExpandableController.build compress encode first rounds levels level initial = some report)
    (target : List Block) (index : Nat) (bridge : Block)
    (targetWidth : CollisionByteMessages.UniformWidth 16 target) (bridgeWidth : bridge.length = 16) :
    CollisionByteMessages.UniformWidth 16 (assemble report.stages index bridge target) := by
  have widths := (CollisionExpandableController.build_sound compress encode injective
    first rounds levels level initial report built).2.2.2.2.2
  have prefixWidth := selected_width report.stages
    (CollisionExpandableSelection.choices report.stages.length (index - 1 - report.stages.length)) widths
  intro block member
  simp only [assemble, List.mem_append, List.mem_singleton] at member
  rcases member with (inPrefix | rfl) | inSuffix
  · exact prefixWidth block inPrefix
  · exact bridgeWidth
  · exact targetWidth block (List.mem_of_mem_drop inSuffix)

end Cryptopals.CollisionExpandableBridge
