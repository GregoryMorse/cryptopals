import MD4C5LowWork55
import MD4A5Work55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Both m14 edits, full ready tests and three-word protected-state replay. -/
namespace Cryptopals.MD4C5M14Work55

open MD4ModificationCore MD4D5Bit18Work55
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Check := MD4StepWork55.Report Bool

attribute [local irreducible] firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4HostC5Replay55.first MD4HostC5Replay55.second

def ready28 (block : Block) : Check :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 14
  let third := MD4A5Work55.c4 block
  let fourth := MD4A5Work55.b4 block
  let next := MD4A5Work55.a5 block
  let mask := MD4C5Bit29Correction55.mask19
  ⟨decide (third.value &&& mask = 0 ∧ prior.value[1] &&& mask = prior.value[2] &&& mask ∧
    fourth.value &&& mask = prior.value[1] &&& mask ∧ next.value &&& mask = fourth.value &&& mask),
    prior.forward + third.forward + fourth.forward + next.forward,
    prior.inverse + third.inverse + fourth.inverse + next.inverse⟩

attribute [local irreducible] ready28

theorem ready28_result (block : Block) :
    (ready28 block).value = decide (MD4C5Bit29Correction55.prepared block) := by
  simp only [ready28, MD4FirstRoundWork55.prefix_result, MD4A5Work55.c4_result,
    MD4A5Work55.b4_result, MD4A5Work55.a5_result, MD4C5Bit29Correction55.prepared]

theorem ready28_forward (block : Block) : (ready28 block).forward = 119 := by
  simp only [ready28, MD4FirstRoundWork55.prefix_forward, MD4A5Work55.c4_forward,
    MD4A5Work55.b4_forward, MD4A5Work55.a5_forward]

theorem ready28_inverse (block : Block) : (ready28 block).inverse = 0 := by
  simp only [ready28, MD4FirstRoundWork55.prefix_inverse, MD4A5Work55.c4_inverse,
    MD4A5Work55.b4_inverse, MD4A5Work55.a5_inverse, Nat.zero_add]

def ready31 (block : Block) : Check :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 14
  let third := MD4A5Work55.c4 block
  let b4 := forwardFirst prior.value[3] third.value prior.value[1] prior.value[2] block[15] 19
  let a5 := forwardSecond prior.value[2] b4 third.value prior.value[1] block[0] 3
  let d5 := forwardSecond prior.value[1] a5 b4 third.value block[4] 5
  let c5 := forwardSecond third.value d5 a5 b4 block[8] 9
  let mask := MD4C5Bit32Correction55.mask21
  ⟨decide (third.value &&& mask = 0 ∧ prior.value[1] &&& mask = prior.value[2] &&& mask ∧
    b4 &&& mask = prior.value[1] &&& mask ∧ a5 &&& mask = b4 &&& mask ∧ c5.getLsbD 30 = true),
    prior.forward + third.forward + 4, prior.inverse + third.inverse⟩

attribute [local irreducible] ready31

theorem ready31_result (block : Block) :
    (ready31 block).value = decide (MD4C5Bit32Correction55.table3PreparedBlock block) := by
  simp only [ready31, MD4FirstRoundWork55.prefix_result, MD4A5Work55.c4_result,
    MD4C5Bit32Correction55.table3PreparedBlock, MD4C5Bit32Correction55.table3Prepared]

theorem ready31_forward (block : Block) : (ready31 block).forward = 33 := by
  simp only [ready31, MD4FirstRoundWork55.prefix_forward, MD4A5Work55.c4_forward]

theorem ready31_inverse (block : Block) : (ready31 block).inverse = 0 := by
  simp only [ready31, MD4FirstRoundWork55.prefix_inverse, MD4A5Work55.c4_inverse, Nat.zero_add]

def edit28 (block : Block) : MD4StepWork55.Report Block :=
  MD4StepWork55.pure (rewriteWord block ⟨0, by decide⟩ ⟨14, by decide⟩ (block[14] + ((1 : Word) <<< 8)))

def edit31 (block : Block) : MD4StepWork55.Report Block :=
  MD4StepWork55.pure (rewriteWord block ⟨0, by decide⟩ ⟨14, by decide⟩ (block[14] + ((1 : Word) <<< 10)))

attribute [local irreducible] edit28 edit31

theorem edit28_result (block : Block) : (edit28 block).value = MD4C5Bit29Correction55.correction block := by
  simp only [edit28, MD4StepWork55.pure, MD4C5Bit29Correction55.correction]

theorem edit31_result (block : Block) : (edit31 block).value = MD4C5Bit32Correction55.table3Correction block := by
  simp only [edit31, MD4StepWork55.pure, MD4C5Bit32Correction55.table3Correction]

theorem edit28_forward (block : Block) : (edit28 block).forward = 0 := by
  simp only [edit28, MD4StepWork55.pure]

theorem edit31_forward (block : Block) : (edit31 block).forward = 0 := by
  simp only [edit31, MD4StepWork55.pure]

theorem edit28_inverse (block : Block) : (edit28 block).inverse = 0 := by
  simp only [edit28, MD4StepWork55.pure]

theorem edit31_inverse (block : Block) : (edit31 block).inverse = 0 := by
  simp only [edit31, MD4StepWork55.pure]

def replayChecks (before after : Block) : List (Unit → Check) :=
  [fun _ => MD4BooleanWork55.pair (firstWord after 16) (firstWord before 16) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (secondWord after 1) (secondWord before 1) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (secondWord after 2) (secondWord before 2) (fun a b => decide (a = b))]

def replay (before after : Block) : Check := MD4BooleanWork55.shortAll (replayChecks before after)

attribute [local irreducible] replay

theorem replay_spec (before after : Block) :
    (replay before after).value = true ↔ MD4HostC5Replay55.m14Replay before after := by
  unfold replay replayChecks MD4HostC5Replay55.m14Replay
  rw [MD4BooleanChainWork55.three_spec]
  refine and_congr ?_ (and_congr ?_ ?_)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 15) (first_host_result before 15)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 0) (second_host_result before 0)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 1) (second_host_result before 1)

theorem replay_forward (before after : Block) : (replay before after).forward ≤ 102 := by
  unfold replay
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (replayChecks before after)) ?_
  simp only [MD4BooleanWork55.all_forward, replayChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_forward, first_forward, second_forward]
  decide

theorem replay_inverse (before after : Block) : (replay before after).inverse ≤ 0 := by
  unfold replay
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (replayChecks before after)) ?_
  simp only [MD4BooleanWork55.all_inverse, replayChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_inverse, first_inverse, second_inverse]
  decide

def post (before after : Block) (index : Nat) : Check :=
  MD4BooleanWork55.shortAll [fun _ => replay before after, fun _ => MD4C5LowWork55.met after index]

attribute [local irreducible] post

theorem post_spec (before after : Block) (index : Nat) :
    (post before after index).value = true ↔
      MD4HostC5Replay55.m14Replay before after ∧ MD4C5LowLoop55.target after index := by
  unfold post
  rw [MD4BooleanChainWork55.two_spec]
  exact and_congr (replay_spec before after)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (MD4C5LowWork55.met_result after index))

theorem post_forward (before after : Block) (index : Nat) : (post before after index).forward ≤ 139 := by
  have bounded := replay_forward before after
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward _) ?_
  simp only [MD4BooleanWork55.all_forward, List.map_cons, List.map_nil, List.sum_cons,
    List.sum_nil, MD4C5LowWork55.met_forward]
  omega

theorem post_inverse (before after : Block) (index : Nat) : (post before after index).inverse ≤ 0 := by
  have bounded := replay_inverse before after
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse _) ?_
  simp only [MD4BooleanWork55.all_inverse, List.map_cons, List.map_nil, List.sum_cons,
    List.sum_nil, MD4C5LowWork55.met_inverse]
  omega

def run28 (block : Block) : MD4StepWork55.Report (Option Block) :=
  MD4BooleanWork55.guarded (MD4C5LowWork55.met block 28) (fun _ => ready28 block)
    (fun _ => edit28 block) (fun after => post block after 28) block

def run31 (block : Block) : MD4StepWork55.Report (Option Block) :=
  MD4BooleanWork55.guarded (MD4C5LowWork55.met block 31) (fun _ => ready31 block)
    (fun _ => edit31 block) (fun after => post block after 31) block

attribute [local irreducible] run28 run31 MD4HostC5Replay55.host28 MD4HostC5Replay55.host31

theorem result28 (block : Block) : (run28 block).value = MD4HostC5Replay55.host28 block := by
  unfold run28 MD4HostC5Replay55.host28
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4C5LowLoop55.target block 28) (MD4C5Bit29Correction55.prepared block)
    (fun after => MD4HostC5Replay55.m14Replay block after ∧ MD4C5LowLoop55.target after 28)
    (by simp only [MD4C5LowWork55.met_result, decide_eq_true_eq])
    (by simp only [ready28_result, decide_eq_true_eq]) (edit28_result block)
    (fun after => post_spec block after 28)

theorem result31 (block : Block) : (run31 block).value = MD4HostC5Replay55.host31 block := by
  unfold run31 MD4HostC5Replay55.host31
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4C5M14Tail55.bit31Met block) (MD4C5Bit32Correction55.table3PreparedBlock block)
    (fun after => MD4HostC5Replay55.m14Replay block after ∧ MD4C5M14Tail55.bit31Met after)
    (by simp only [MD4C5LowWork55.met_result, MD4C5LowLoop55.target, MD4C5M14Tail55.bit31Met, decide_eq_true_eq])
    (by simp only [ready31_result, decide_eq_true_eq]) (edit31_result block)
    (fun after => by simpa only [MD4C5LowLoop55.target, MD4C5M14Tail55.bit31Met] using post_spec block after 31)

theorem forward28 (block : Block) : (run28 block).forward ≤ 295 := by
  unfold run28
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 37 119 0 139
    (MD4C5LowWork55.met_forward block 28).le (ready28_forward block).le (edit28_forward block).le
    (fun after => post_forward block after 28)

theorem forward31 (block : Block) : (run31 block).forward ≤ 209 := by
  unfold run31
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 37 33 0 139
    (MD4C5LowWork55.met_forward block 31).le (ready31_forward block).le (edit31_forward block).le
    (fun after => post_forward block after 31)

theorem inverse28 (block : Block) : (run28 block).inverse ≤ 0 := by
  unfold run28
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 0 0
    (MD4C5LowWork55.met_inverse block 28).le (ready28_inverse block).le (edit28_inverse block).le
    (fun after => post_inverse block after 28)

theorem inverse31 (block : Block) : (run31 block).inverse ≤ 0 := by
  unfold run31
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 0 0
    (MD4C5LowWork55.met_inverse block 31).le (ready31_inverse block).le (edit31_inverse block).le
    (fun after => post_inverse block after 31)

end Cryptopals.MD4C5M14Work55
