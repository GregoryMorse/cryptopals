import MD4C5LowWork55
import MD4A5Work55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Signed m8 edits and four inverse restores, with both full host replays. -/
namespace Cryptopals.MD4C5M8Work55

open MD4ModificationCore MD4D5Bit18Work55
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Check := MD4StepWork55.Report Bool

attribute [local irreducible] firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4HostC5Replay55.first MD4HostC5Replay55.second

def signed (block : Block) (bit : BitVec 5) : MD4StepWork55.Report Word :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 8
  let output := forwardFirst prior.value[0] prior.value[1] prior.value[2] prior.value[3] block[8] 3
  let delta : Word := (1 : Word) <<< bit.toNat
  ⟨if output.getLsbD (bit + 3).toNat then block[8] - delta else block[8] + delta,
    prior.forward + 1, prior.inverse⟩

attribute [local irreducible] signed

theorem signed_result (block : Block) (bit : BitVec 5) :
    (signed block bit).value = MD4C5M8Correction55.signedM8 block bit := by
  simp only [signed, MD4FirstRoundWork55.prefix_result, MD4C5M8Correction55.signedM8]

theorem signed_forward (block : Block) (bit : BitVec 5) : (signed block bit).forward = 9 := by
  simp only [signed, MD4FirstRoundWork55.prefix_forward]

theorem signed_inverse (block : Block) (bit : BitVec 5) : (signed block bit).inverse = 0 := by
  simp only [signed, MD4FirstRoundWork55.prefix_inverse]

def restoreIndices : List (Fin 16) := [⟨9, by decide⟩, ⟨10, by decide⟩, ⟨11, by decide⟩, ⟨12, by decide⟩]

def repair (block : Block) (word : Word) : MD4StepWork55.Report Block :=
  MD4StepLoops55.fold (MD4A5Work55.restoreTarget MD4.initial block)
    (rewriteWord block ⟨0, by decide⟩ ⟨8, by decide⟩ word) restoreIndices

attribute [local irreducible] repair

theorem repair_result (block : Block) (word : Word) :
    (repair block word).value = MD4GeneralRepair55.modifyAndRepair MD4.initial block ⟨8, by decide⟩ word := by
  unfold repair
  rw [MD4StepLoops55.fold_result (MD4A5Work55.restoreTarget MD4.initial block)
    (fun current index => forceFirstRoundStep MD4.initial current index
      (firstRoundPrefix MD4.initial block (index.val + 1))[1]) (MD4A5Work55.restore_result MD4.initial block)]
  rfl

theorem repair_forward (block : Block) (word : Word) : (repair block word).forward ≤ 88 := by
  unfold repair
  exact MD4StepLoops55.fold_forward (MD4A5Work55.restoreTarget MD4.initial block)
    (fun index => 2 * index.val + 1) (fun current index => (MD4A5Work55.restore_forward MD4.initial block current index).le)
    _ restoreIndices

theorem repair_inverse (block : Block) (word : Word) : (repair block word).inverse ≤ 4 := by
  unfold repair
  exact MD4StepLoops55.fold_inverse (MD4A5Work55.restoreTarget MD4.initial block)
    (fun _ => 1) (fun current index => (MD4A5Work55.restore_inverse MD4.initial block current index).le)
    _ restoreIndices

def edit (block : Block) (bit : BitVec 5) : MD4StepWork55.Report Block :=
  MD4StepWork55.bind (signed block bit) (repair block)

attribute [local irreducible] edit

theorem edit_result (block : Block) (bit : BitVec 5) :
    (edit block bit).value = MD4C5M8Correction55.corrected block bit := by
  simp only [edit, MD4StepWork55.bind_value, signed_result, repair_result, MD4C5M8Correction55.corrected]

theorem edit_forward (block : Block) (bit : BitVec 5) : (edit block bit).forward ≤ 97 := by
  have bounded := repair_forward block (signed block bit).value
  simp only [edit, MD4StepWork55.bind_forward, signed_forward]
  omega

theorem edit_inverse (block : Block) (bit : BitVec 5) : (edit block bit).inverse ≤ 4 := by
  simpa only [edit, MD4StepWork55.bind_inverse, signed_inverse, Nat.zero_add] using
    repair_inverse block (signed block bit).value

def set30 (block : Block) : Check :=
  MD4BooleanWork55.test (secondWord block 3) (fun word => decide (word.getLsbD 30 = true))

attribute [local irreducible] set30

theorem set30_result (block : Block) : (set30 block).value = decide (MD4C5M8Loop55.bit30Set block) := by
  simp only [set30, MD4BooleanWork55.test_result, second_result, MD4C5M8Loop55.bit30Set]

theorem set30_forward (block : Block) : (set30 block).forward = 19 := by
  simp only [set30, MD4BooleanWork55.test_forward, second_forward]

theorem set30_inverse (block : Block) : (set30 block).inverse = 0 := by
  simp only [set30, MD4BooleanWork55.test_inverse, second_inverse]

def replayChecks (before after : Block) (bit : BitVec 5) : List (Unit → Check) :=
  [fun _ => MD4BooleanWork55.pair (firstWord after 9) (firstWord before 9)
      (fun left right => decide (left ^^^ right = ((1 : Word) <<< (bit + 3).toNat))),
   fun _ => MD4BooleanWork55.pair (firstWord after 10) (firstWord before 10) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (firstWord after 11) (firstWord before 11) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (firstWord after 12) (firstWord before 12) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (firstWord after 13) (firstWord before 13) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (secondWord after 1) (secondWord before 1) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (secondWord after 2) (secondWord before 2) (fun a b => decide (a = b))]

def replay (before after : Block) (bit : BitVec 5) : Check :=
  MD4BooleanWork55.shortAll (replayChecks before after bit)

attribute [local irreducible] replay

theorem replay_spec (before after : Block) (bit : BitVec 5) :
    (replay before after bit).value = true ↔ MD4HostC5Replay55.m8Replay before after bit := by
  unfold replay replayChecks MD4HostC5Replay55.m8Replay
  rw [MD4BooleanChainWork55.seven_spec]
  refine and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ ?_)))))
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 8) (first_host_result before 8)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 9) (first_host_result before 9)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 10) (first_host_result before 10)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 11) (first_host_result before 11)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 12) (first_host_result before 12)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 0) (second_host_result before 0)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 1) (second_host_result before 1)

theorem replay_forward (before after : Block) (bit : BitVec 5) : (replay before after bit).forward ≤ 180 := by
  unfold replay
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (replayChecks before after bit)) ?_
  simp only [MD4BooleanWork55.all_forward, replayChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_forward, first_forward, second_forward]
  decide

theorem replay_inverse (before after : Block) (bit : BitVec 5) : (replay before after bit).inverse ≤ 0 := by
  unfold replay
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (replayChecks before after bit)) ?_
  simp only [MD4BooleanWork55.all_inverse, replayChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_inverse, first_inverse, second_inverse]
  decide

def post (before after : Block) (bit : BitVec 5) (target : Block → Check) : Check :=
  MD4BooleanWork55.shortAll [fun _ => replay before after bit, fun _ => target after]

attribute [local irreducible] post

theorem post_spec (before after : Block) (bit : BitVec 5) (target : Block → Check)
    (p : Block → Prop) (valid : ∀ block, (target block).value = true ↔ p block) :
    (post before after bit target).value = true ↔ MD4HostC5Replay55.m8Replay before after bit ∧ p after := by
  unfold post
  rw [MD4BooleanChainWork55.two_spec]
  exact and_congr (replay_spec before after bit) (valid after)

theorem post_forward (before after : Block) (bit : BitVec 5) (target : Block → Check)
    (cap : Nat) (bounded : (target after).forward ≤ cap) :
    (post before after bit target).forward ≤ 180 + cap := by
  have replayBound := replay_forward before after bit
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward _) ?_
  simp only [MD4BooleanWork55.all_forward, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  omega

theorem post_inverse (before after : Block) (bit : BitVec 5) (target : Block → Check)
    (bounded : (target after).inverse ≤ 0) : (post before after bit target).inverse ≤ 0 := by
  have replayBound := replay_inverse before after bit
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse _) ?_
  simp only [MD4BooleanWork55.all_inverse, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
  omega

def run29 (block : Block) : MD4StepWork55.Report (Option Block) :=
  MD4BooleanWork55.guarded (MD4C5LowWork55.met block 29) (fun _ => MD4StepWork55.pure true)
    (fun _ => edit block 20) (fun after => post block after 20 (fun value => MD4C5LowWork55.met value 29)) block

def run30 (block : Block) : MD4StepWork55.Report (Option Block) :=
  MD4BooleanWork55.guarded (set30 block) (fun _ => MD4StepWork55.pure true)
    (fun _ => edit block 21) (fun after => post block after 21 set30) block

attribute [local irreducible] run29 run30 MD4HostC5Replay55.host29 MD4HostC5Replay55.host30

theorem result29 (block : Block) : (run29 block).value = MD4HostC5Replay55.host29 block := by
  unfold run29 MD4HostC5Replay55.host29
  have same := MD4BooleanWork55.guarded_result_iff
    (MD4C5LowWork55.met block 29) (fun _ => MD4StepWork55.pure true)
    (fun _ => edit block 20)
    (fun after => post block after 20 (fun value => MD4C5LowWork55.met value 29))
    block (MD4C5M8Correction55.corrected block 20)
    (MD4C5M8Loop55.bit29Met block) True
    (fun after => MD4HostC5Replay55.m8Replay block after 20 ∧ MD4C5M8Loop55.bit29Met after)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (MD4C5LowWork55.met_result block 29))
    (Iff.intro (fun _ => True.intro) (fun _ => rfl)) (edit_result block 20)
    (fun after => post_spec block after 20 (fun value => MD4C5LowWork55.met value 29)
      MD4C5M8Loop55.bit29Met
      (fun value => MD4BooleanWork55.truth_of_eq_decide _ _ (MD4C5LowWork55.met_result value 29)))
  simpa only [ite_true] using same

theorem result30 (block : Block) : (run30 block).value = MD4HostC5Replay55.host30 block := by
  unfold run30 MD4HostC5Replay55.host30
  have same := MD4BooleanWork55.guarded_result_iff
    (set30 block) (fun _ => MD4StepWork55.pure true) (fun _ => edit block 21)
    (fun after => post block after 21 set30) block (MD4C5M8Correction55.corrected block 21)
    (MD4C5M8Loop55.bit30Set block) True
    (fun after => MD4HostC5Replay55.m8Replay block after 21 ∧ MD4C5M8Loop55.bit30Set after)
    (by simp only [set30_result, decide_eq_true_eq])
    (Iff.intro (fun _ => True.intro) (fun _ => rfl)) (edit_result block 21)
    (fun after => post_spec block after 21 set30 MD4C5M8Loop55.bit30Set
      (fun value => MD4BooleanWork55.truth_of_eq_decide _ _ (set30_result value)))
  simpa only [ite_true] using same

theorem forward29 (block : Block) : (run29 block).forward ≤ 351 := by
  unfold run29
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 37 0 97 217
    (MD4C5LowWork55.met_forward block 29).le (Nat.le_refl _) (edit_forward block 20)
    (fun after => post_forward block after 20 _ 37 (MD4C5LowWork55.met_forward after 29).le)

theorem forward30 (block : Block) : (run30 block).forward ≤ 315 := by
  unfold run30
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 19 0 97 199
    (set30_forward block).le (Nat.le_refl _) (edit_forward block 21)
    (fun after => post_forward block after 21 _ 19 (set30_forward after).le)

theorem inverse29 (block : Block) : (run29 block).inverse ≤ 4 := by
  unfold run29
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 4 0
    (MD4C5LowWork55.met_inverse block 29).le (Nat.le_refl _) (edit_inverse block 20)
    (fun after => post_inverse block after 20 _ (MD4C5LowWork55.met_inverse after 29).le)

theorem inverse30 (block : Block) : (run30 block).inverse ≤ 4 := by
  unfold run30
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 4 0
    (set30_inverse block).le (Nat.le_refl _) (edit_inverse block 21)
    (fun after => post_inverse block after 21 _ (set30_inverse after).le)

end Cryptopals.MD4C5M8Work55
