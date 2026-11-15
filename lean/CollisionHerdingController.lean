import CollisionDiamondPaths
import CollisionCascadePublic
import Solution7_54

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionHerdingController

open CollisionJouxController CollisionDiamondMerge CollisionDiamondController

variable {State : Type} [DecidableEq State]

abbrev padding := CollisionCascadePublic.padding

def bridge (compress : State → Block → State) (encode : State → Nat) (initial : State)
    (prefixBlocks : List Block) (leaves : List State) (candidates : List Block) :=
  CollisionCacheRepresentation.crossScan (compress (Joux.iterate compress initial prefixBlocks))
    (fun state => CollisionTargetCache.buildLast (fun _ => none)
      (leaves.map fun leaf => (leaf, encode leaf)) (encode state)) candidates

theorem bridge_equivalent (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (initial : State)
    (prefixBlocks : List Block) (leaves : List State) (candidates : List Block) :
    bridge compress encode initial prefixBlocks leaves candidates =
      FiniteCrossSearch.scan (compress (Joux.iterate compress initial prefixBlocks))
        ((leaves.map fun leaf => (leaf, leaf)).reverse) candidates := by
  apply CollisionCacheRepresentation.cross_scan_equivalent
  intro state
  have equal := CollisionTargetCache.indexed_last_lookup encode injective
    (leaves.map fun leaf => (leaf, leaf)) state
  simpa only [List.map_map, Function.comp_def] using equal

theorem bridge_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (initial : State)
    (prefixBlocks : List Block) (leaves : List State) (candidates : List Block) :
    (bridge compress encode initial prefixBlocks leaves candidates).calls ≤ candidates.length := by
  rw [bridge_equivalent compress encode injective]
  exact FiniteCrossSearch.scan_calls_bound _ _ _

theorem bridge_sound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (initial : State)
    (prefixBlocks : List Block) (leaves : List State) (candidates : List Block)
    (leaf : State) (block : Block)
    (found : (bridge compress encode initial prefixBlocks leaves candidates).hit = some (leaf, block)) :
    leaf ∈ leaves ∧ block ∈ candidates ∧ compress (Joux.iterate compress initial prefixBlocks) block = leaf := by
  rw [bridge_equivalent compress encode injective] at found
  obtain ⟨cached, member⟩ := FiniteCrossSearch.scan_sound _ _ _ leaf block found
  obtain ⟨saved, savedIn, equal⟩ := List.mem_map.mp (List.mem_reverse.mp cached)
  obtain ⟨rfl, output⟩ := Prod.mk.inj equal
  exact ⟨savedIn, member, output.symm⟩

theorem bridge_failure_iff (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (initial : State)
    (prefixBlocks : List Block) (leaves : List State) (candidates : List Block) :
    (bridge compress encode initial prefixBlocks leaves candidates).hit = none ↔
      ∀ block ∈ candidates, compress (Joux.iterate compress initial prefixBlocks) block ∉ leaves := by
  rw [bridge_equivalent compress encode injective, ← List.map_reverse]
  simpa only [List.mem_reverse] using FiniteCrossSearch.bridge_failure_iff
    (compress (Joux.iterate compress initial prefixBlocks)) leaves.reverse candidates

theorem bridge_completes (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (initial : State)
    (prefixBlocks : List Block) (leaves : List State) (candidates : List Block)
    (overlap : ∃ block ∈ candidates, compress (Joux.iterate compress initial prefixBlocks) block ∈ leaves) :
    ∃ pair, (bridge compress encode initial prefixBlocks leaves candidates).hit = some pair := by
  cases found : (bridge compress encode initial prefixBlocks leaves candidates).hit with
  | some pair => exact ⟨pair, rfl⟩
  | none =>
      obtain ⟨block, member, hit⟩ := overlap
      exact False.elim ((bridge_failure_iff compress encode injective initial prefixBlocks leaves candidates).mp found block member hit)

omit [DecidableEq State] in
def commitment (compress : State → Block → State) (diamond : Diamond State) (prefixLength : Nat) : State :=
  Joux.iterate compress diamond.root (padding (prefixLength + 1 + diamond.levels.length))

inductive Failure where
  | bridge | path | root | length | digest
deriving DecidableEq, Repr

structure Prediction (State : Type) where
  revealed : List Block
  commitment : State
  leaf : State
  bridgeBlock : Block
  totalBlocks : Nat

structure OnlineRun (State : Type) where
  outcome : Except Failure (Prediction State)
  calls : Nat

/-- Only the prefix length enters the offline commitment. The prefix bytes
are used later for the bridge and the saved path; path reads add no hashes. -/
def reveal (compress : State → Block → State) (encode : State → Nat) (initial : State)
    (leaves : List State) (diamond : Diamond State) (prefixBlocks : List Block) (candidates : List Block) : OnlineRun State :=
  let published := commitment compress diamond prefixBlocks.length
  let bridgeRun := bridge compress encode initial prefixBlocks leaves candidates
  let prefixWork := prefixBlocks.length + bridgeRun.calls
  match bridgeRun.hit with
  | none => ⟨.error .bridge, prefixWork⟩
  | some (leaf, block) =>
      match CollisionDiamondPaths.read encode diamond.levels leaf with
      | none => ⟨.error .path, prefixWork⟩
      | some (path, last) =>
          if last ≠ diamond.root then ⟨.error .root, prefixWork⟩
          else
            let message := prefixBlocks ++ [block] ++ path
            let total := prefixBlocks.length + 1 + diamond.levels.length
            if message.length ≠ total then ⟨.error .length, prefixWork⟩
            else
              let checked := Joux.iterate compress initial (message ++ padding message.length)
              let work := prefixWork + (message ++ padding message.length).length
              if checked ≠ published then ⟨.error .digest, work⟩
              else ⟨.ok ⟨message, published, leaf, block, total⟩, work⟩

theorem reveal_work_bound (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (initial : State) (leaves : List State)
    (diamond : Diamond State) (prefixBlocks : List Block) (candidates : List Block) :
    (reveal compress encode initial leaves diamond prefixBlocks candidates).calls ≤
      2 * prefixBlocks.length + candidates.length + diamond.levels.length + 2 := by
  have bound := bridge_bound compress encode injective initial prefixBlocks leaves candidates
  dsimp only [reveal]
  split
  · dsimp; omega
  · rename_i leaf block found
    split
    · dsimp; omega
    · rename_i path last saved
      have count := CollisionDiamondPaths.read_length encode diamond.levels leaf path last saved
      split
      · dsimp; omega
      · split
        · dsimp; omega
        · simp only [List.length_append, List.length_cons, List.length_nil, CollisionCascadePublic.padding_one_block]
          split <;> dsimp <;> omega

theorem reveal_on_generated_hit (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (initial : State)
    (leaves : List State) (diamond : Diamond State)
    (built : (CollisionDiamondController.build compress encode first rounds depth level leaves).outcome = .ok diamond)
    (prefixBlocks : List Block) (candidates : List Block) (leaf : State) (block : Block)
    (found : (bridge compress encode initial prefixBlocks leaves candidates).hit = some (leaf, block)) :
    ∃ prediction, (reveal compress encode initial leaves diamond prefixBlocks candidates).outcome = .ok prediction ∧
      prediction.revealed.length = prefixBlocks.length + 1 + depth ∧
      prediction.commitment = commitment compress diamond prefixBlocks.length ∧
      Joux.iterate compress initial (prediction.revealed ++ padding prediction.revealed.length) = prediction.commitment ∧
      ∃ path, prediction.revealed = prefixBlocks ++ [block] ++ path ∧ path.length = depth ∧
        CollisionByteMessages.UniformWidth 16 path := by
  obtain ⟨member, _, bridgeHit⟩ := bridge_sound compress encode injective initial prefixBlocks leaves candidates leaf block found
  obtain ⟨path, saved, length, width, reaches⟩ := CollisionDiamondPaths.generated_path
    compress encode injective first rounds depth level leaves diamond built leaf member
  have levelCount := (build_certified compress encode injective first rounds depth level leaves diamond built).1
  have messageLength : (prefixBlocks ++ [block] ++ path).length = prefixBlocks.length + 1 + diamond.levels.length := by
    simp only [List.length_append, List.length_cons, List.length_nil, length, levelCount]
  have messageState : Joux.iterate compress initial (prefixBlocks ++ [block] ++ path) = diamond.root := by
    simpa only [List.append_assoc, List.cons_append, List.nil_append] using
      Herding.bridge_and_path_reach_commitment compress initial leaf diamond.root prefixBlocks path block bridgeHit reaches
  have digestEqual : Joux.iterate compress initial
      ((prefixBlocks ++ [block] ++ path) ++ padding (prefixBlocks ++ [block] ++ path).length) =
      commitment compress diamond prefixBlocks.length := by
    rw [Joux.iterate_append, messageState, messageLength]
    rfl
  have checkedEqual : Joux.iterate compress initial
      ((prefixBlocks ++ [block] ++ path) ++ padding (prefixBlocks.length + 1 + diamond.levels.length)) =
      commitment compress diamond prefixBlocks.length := by
    simpa only [messageLength] using digestEqual
  refine ⟨⟨prefixBlocks ++ [block] ++ path, commitment compress diamond prefixBlocks.length, leaf, block,
      prefixBlocks.length + 1 + diamond.levels.length⟩, ?_, ?_, rfl, digestEqual, path, rfl, length, width⟩
  · simp only [reveal, found, saved, ne_eq, not_true_eq_false,
      messageLength, checkedEqual, ↓reduceIte]
  · simpa only [levelCount] using messageLength

theorem no_prediction_iff_bridge_failure (compress : State → Block → State) (encode : State → Nat)
    (injective : Function.Injective encode) (first rounds depth level : Nat) (initial : State)
    (leaves : List State) (diamond : Diamond State)
    (built : (CollisionDiamondController.build compress encode first rounds depth level leaves).outcome = .ok diamond)
    (prefixBlocks : List Block) (candidates : List Block) :
    (¬ ∃ prediction, (reveal compress encode initial leaves diamond prefixBlocks candidates).outcome = .ok prediction) ↔
      (bridge compress encode initial prefixBlocks leaves candidates).hit = none := by
  constructor
  · intro absent
    cases found : (bridge compress encode initial prefixBlocks leaves candidates).hit with
    | none => rfl
    | some pair =>
        obtain ⟨prediction, returned, _⟩ := reveal_on_generated_hit compress encode injective first rounds depth level initial
          leaves diamond built prefixBlocks candidates pair.1 pair.2 found
        exact False.elim (absent ⟨prediction, returned⟩)
  · intro failed ⟨prediction, returned⟩
    simp [reveal, failed] at returned

end Cryptopals.CollisionHerdingController
