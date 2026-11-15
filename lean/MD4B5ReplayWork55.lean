import MD4BooleanChainWork55
import MD4B5LocalWork55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Full-state tail replays, B3 traces and the host's nonzero-XOR tests. -/
namespace Cryptopals.MD4B5ReplayWork55

open MD4ModificationCore MD4D5Bit18Work55
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Check := MD4StepWork55.Report Bool

attribute [local irreducible] firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4HostC5Replay55.first MD4HostC5Replay55.second

def met28 (block : Block) : Check :=
  MD4BooleanWork55.pair (secondWord block 4) (secondWord block 3)
    (fun left right => decide (left.getLsbD 28 = right.getLsbD 28))

def met29 (block : Block) : Check :=
  MD4BooleanWork55.test (secondWord block 4) (fun word => decide (word.getLsbD 29 = true))

def met31 (block : Block) : Check :=
  MD4BooleanWork55.test (secondWord block 4) (fun word => decide (word.getLsbD 31 = false))

attribute [local irreducible] met28 met29 met31

theorem met28_result (block : Block) : (met28 block).value = decide (MD4B5Ordered55.b5Bit28Met block) := by
  simp only [met28, MD4BooleanWork55.pair_result, second_result, MD4B5Ordered55.b5Bit28Met]

theorem met29_result (block : Block) : (met29 block).value = decide (MD4B5Ordered55.b5Bit29Met block) := by
  simp only [met29, MD4BooleanWork55.test_result, second_result, MD4B5Ordered55.b5Bit29Met]

theorem met31_result (block : Block) : (met31 block).value = decide (MD4B5Ordered55.b5Bit31Met block) := by
  simp only [met31, MD4BooleanWork55.test_result, second_result, MD4B5Ordered55.b5Bit31Met]

theorem met28_forward (block : Block) : (met28 block).forward = 39 := by
  simp only [met28, MD4BooleanWork55.pair_forward, second_forward]

theorem met29_forward (block : Block) : (met29 block).forward = 20 := by
  simp only [met29, MD4BooleanWork55.test_forward, second_forward]

theorem met31_forward (block : Block) : (met31 block).forward = 20 := by
  simp only [met31, MD4BooleanWork55.test_forward, second_forward]

theorem met28_inverse (block : Block) : (met28 block).inverse = 0 := by
  simp only [met28, MD4BooleanWork55.pair_inverse, second_inverse, Nat.zero_add]

theorem met29_inverse (block : Block) : (met29 block).inverse = 0 := by
  simp only [met29, MD4BooleanWork55.test_inverse, second_inverse]

theorem met31_inverse (block : Block) : (met31 block).inverse = 0 := by
  simp only [met31, MD4BooleanWork55.test_inverse, second_inverse]

def tailChecks (before after : Block) : List (Unit → Check) :=
  [fun _ => MD4BooleanWork55.pair
      (MD4FirstRoundWork55.firstPrefix MD4.initial after 16)
      (MD4FirstRoundWork55.firstPrefix MD4.initial before 16) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (MD4SecondPrefixWork55.run after 3)
      (MD4SecondPrefixWork55.run before 3) (fun a b => decide (a = b))]

def tail (before after : Block) : Check := MD4BooleanWork55.shortAll (tailChecks before after)

attribute [local irreducible] tail

theorem tail_spec (before after : Block) :
    (tail before after).value = true ↔ MD4HostB5Replay55.tailReplay before after := by
  unfold tail tailChecks MD4HostB5Replay55.tailReplay
  rw [MD4BooleanChainWork55.two_spec]
  refine and_congr ?_ ?_
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _
      (MD4FirstRoundWork55.prefix_result MD4.initial after 16)
      (MD4FirstRoundWork55.prefix_result MD4.initial before 16)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _
      (MD4SecondPrefixWork55.result after 3) (MD4SecondPrefixWork55.result before 3)

theorem tail_forward (before after : Block) : (tail before after).forward ≤ 70 := by
  unfold tail
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (tailChecks before after)) ?_
  simp only [MD4BooleanWork55.all_forward, tailChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_forward,
    MD4FirstRoundWork55.prefix_forward, MD4SecondPrefixWork55.forward]
  decide

theorem tail_inverse (before after : Block) : (tail before after).inverse ≤ 0 := by
  unfold tail
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (tailChecks before after)) ?_
  simp only [MD4BooleanWork55.all_inverse, tailChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_inverse,
    MD4FirstRoundWork55.prefix_inverse, MD4SecondPrefixWork55.inverse]
  decide

def postChecks (before after : Block) (index : Nat) (delta : Word) : List (Unit → Check) :=
  [fun _ => tail before after,
   fun _ => MD4BooleanWork55.pair (firstWord after 12) (firstWord before 12)
      (fun a b => decide (a = b + delta)),
   fun _ => MD4BooleanWork55.pair (secondWord before 4) (secondWord after 4)
      (fun a b => decide ((a ^^^ b) &&& ((1 : Word) <<< index) ≠ 0))]

def post (before after : Block) (index : Nat) (delta : Word) : Check :=
  MD4BooleanWork55.shortAll (postChecks before after index delta)

attribute [local irreducible] post

theorem post_spec (before after : Block) (index : Nat) (delta : Word) :
    (post before after index delta).value = true ↔
      MD4HostB5Replay55.tailReplay before after ∧
      MD4HostC5Replay55.first after 11 = MD4HostC5Replay55.first before 11 + delta ∧
      (MD4HostC5Replay55.second before 3 ^^^ MD4HostC5Replay55.second after 3) &&&
        ((1 : Word) <<< index) ≠ 0 := by
  unfold post postChecks
  rw [MD4BooleanChainWork55.three_spec]
  refine and_congr (tail_spec before after) (and_congr ?_ ?_)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 11) (first_host_result before 11)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result before 3) (second_host_result after 3)

theorem post_forward (before after : Block) (index : Nat) (delta : Word) :
    (post before after index delta).forward ≤ 134 := by
  have bounded := tail_forward before after
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (postChecks before after index delta)) ?_
  simp only [MD4BooleanWork55.all_forward, postChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_forward, first_forward, second_forward]
  omega

theorem post_inverse (before after : Block) (index : Nat) (delta : Word) :
    (post before after index delta).inverse ≤ 0 := by
  have bounded := tail_inverse before after
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (postChecks before after index delta)) ?_
  simp only [MD4BooleanWork55.all_inverse, postChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_inverse, first_inverse, second_inverse]
  omega

end Cryptopals.MD4B5ReplayWork55
