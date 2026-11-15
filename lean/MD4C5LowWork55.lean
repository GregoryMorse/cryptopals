import MD4BooleanChainWork55
import MD4D5Bit18Work55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! All-input prices for the two low C5 host branches. The m6 inverse,
rejected selector and post-edit replay are part of the counted source.
Only MD4 forward/inverse word steps are counted in these two fields. -/
namespace Cryptopals.MD4C5LowWork55

open MD4ModificationCore MD4D5Bit18Work55
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Check := MD4StepWork55.Report Bool

attribute [local irreducible] firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4HostC5Replay55.first MD4HostC5Replay55.second

def met (block : Block) (index : Nat) : Check :=
  MD4BooleanWork55.pair (secondWord block 3) (secondWord block 2)
    (fun left right => decide (left.getLsbD index = right.getLsbD index))

attribute [local irreducible] met

theorem met_result (block : Block) (index : Nat) :
    (met block index).value = decide (MD4C5LowLoop55.target block index) := by
  simp only [met, MD4BooleanWork55.pair_result, second_result, MD4C5LowLoop55.target]

theorem met_forward (block : Block) (index : Nat) : (met block index).forward = 37 := by
  simp only [met, MD4BooleanWork55.pair_forward, second_forward]

theorem met_inverse (block : Block) (index : Nat) : (met block index).inverse = 0 := by
  simp only [met, MD4BooleanWork55.pair_inverse, second_inverse, Nat.zero_add]

def ready (block : Block) (bit : BitVec 5) : Check :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 5
  let d2 := forwardFirst prior.value[0] prior.value[1] prior.value[2] prior.value[3] block[5] 7
  let c2 := forwardFirst prior.value[3] d2 prior.value[1] prior.value[2] block[6] 11
  let b2 := forwardFirst prior.value[2] c2 d2 prior.value[1] block[7] 19
  let mask := MD4C5M5Correction55.stateMask bit
  ⟨decide (d2 &&& mask = 0 ∧ c2 &&& mask = 0 ∧ b2 &&& mask = 0),
    prior.forward + 3, prior.inverse⟩

attribute [local irreducible] ready

theorem ready_result (block : Block) (bit : BitVec 5) :
    (ready block bit).value = decide (MD4C5LowLoop55.guards block bit) := by
  simp only [ready, MD4FirstRoundWork55.prefix_result, MD4C5LowLoop55.guards,
    MD4C5M6Fallback55.prepared]

theorem ready_forward (block : Block) (bit : BitVec 5) : (ready block bit).forward = 8 := by
  simp only [ready, MD4FirstRoundWork55.prefix_forward]

theorem ready_inverse (block : Block) (bit : BitVec 5) : (ready block bit).inverse = 0 := by
  simp only [ready, MD4FirstRoundWork55.prefix_inverse]

def edit (block : Block) (bit : BitVec 5) : MD4StepWork55.Report Block :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block 5
  let d2 := forwardFirst prior.value[0] prior.value[1] prior.value[2] prior.value[3] block[5] 7
  let c2 := forwardFirst prior.value[3] d2 prior.value[1] prior.value[2] block[6] 11
  let changedD2 := forwardFirst prior.value[0] prior.value[1] prior.value[2] prior.value[3]
    (block[5] + MD4C5M5Correction55.inputMask bit) 7
  let m6 := recoverFirstWord prior.value[3] changedD2 prior.value[1] prior.value[2] c2 11
  ⟨rewriteWord (MD4C5M5Correction55.correction block bit) ⟨0, by decide⟩ ⟨6, by decide⟩ m6,
    prior.forward + 3, prior.inverse + 1⟩

attribute [local irreducible] edit

theorem edit_result (block : Block) (bit : BitVec 5) :
    (edit block bit).value = MD4C5M6Fallback55.correction block bit := by
  simp only [edit, MD4FirstRoundWork55.prefix_result, MD4C5M6Fallback55.correction,
    MD4C5M6Fallback55.correctionWord6, MD4C5M6Fallback55.repairedM6]

theorem edit_forward (block : Block) (bit : BitVec 5) : (edit block bit).forward = 8 := by
  simp only [edit, MD4FirstRoundWork55.prefix_forward]

theorem edit_inverse (block : Block) (bit : BitVec 5) : (edit block bit).inverse = 1 := by
  simp only [edit, MD4FirstRoundWork55.prefix_inverse]

def replayChecks (before after : Block) (bit : BitVec 5) : List (Unit → Check) :=
  [fun _ => MD4BooleanWork55.pair (firstWord after 6) (firstWord before 6)
      (fun left right => decide (left ^^^ right = MD4C5M5Correction55.stateMask bit)),
   fun _ => MD4BooleanWork55.pair (firstWord after 7) (firstWord before 7) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (firstWord after 8) (firstWord before 8) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (firstWord after 9) (firstWord before 9) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (firstWord after 10) (firstWord before 10) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (secondWord after 1) (secondWord before 1) (fun a b => decide (a = b)),
   fun _ => MD4BooleanWork55.pair (secondWord after 2) (secondWord before 2) (fun a b => decide (a = b))]

def replay (before after : Block) (bit : BitVec 5) : Check :=
  MD4BooleanWork55.shortAll (replayChecks before after bit)

attribute [local irreducible] replay

theorem replay_spec (before after : Block) (bit : BitVec 5) :
    (replay before after bit).value = true ↔ MD4HostC5Replay55.lowReplay before after bit := by
  unfold replay replayChecks MD4HostC5Replay55.lowReplay
  rw [MD4BooleanChainWork55.seven_spec]
  refine and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ ?_)))))
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 5) (first_host_result before 5)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 6) (first_host_result before 6)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 7) (first_host_result before 7)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 8) (first_host_result before 8)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 9) (first_host_result before 9)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 0) (second_host_result before 0)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 1) (second_host_result before 1)

theorem replay_forward (before after : Block) (bit : BitVec 5) : (replay before after bit).forward ≤ 150 := by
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

def post (before after : Block) (bit : BitVec 5) (index : Nat) : Check :=
  MD4BooleanWork55.shortAll [fun _ => replay before after bit, fun _ => met after index]

attribute [local irreducible] post

theorem post_spec (before after : Block) (bit : BitVec 5) (index : Nat) :
    (post before after bit index).value = true ↔
      MD4HostC5Replay55.lowReplay before after bit ∧ MD4C5LowLoop55.target after index := by
  unfold post
  rw [MD4BooleanChainWork55.two_spec]
  exact and_congr (replay_spec before after bit)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (met_result after index))

theorem post_forward (before after : Block) (bit : BitVec 5) (index : Nat) :
    (post before after bit index).forward ≤ 187 := by
  have bounded := replay_forward before after bit
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward _) ?_
  simp only [MD4BooleanWork55.all_forward, List.map_cons, List.map_nil, List.sum_cons,
    List.sum_nil, met_forward]
  omega

theorem post_inverse (before after : Block) (bit : BitVec 5) (index : Nat) :
    (post before after bit index).inverse ≤ 0 := by
  have bounded := replay_inverse before after bit
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse _) ?_
  simp only [MD4BooleanWork55.all_inverse, List.map_cons, List.map_nil, List.sum_cons,
    List.sum_nil, met_inverse]
  omega

def run (block : Block) (bit : BitVec 5) (index : Nat) : MD4StepWork55.Report (Option Block) :=
  MD4BooleanWork55.guarded (met block index) (fun _ => ready block bit) (fun _ => edit block bit)
    (fun after => post block after bit index) block

attribute [local irreducible] run MD4HostC5Replay55.host25 MD4HostC5Replay55.host26

theorem result25 (block : Block) : (run block 9 25).value = MD4HostC5Replay55.host25 block := by
  unfold run MD4HostC5Replay55.host25
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4C5LowLoop55.target block 25) (MD4C5LowLoop55.guards block 9)
    (fun after => MD4HostC5Replay55.lowReplay block after 9 ∧ MD4C5LowLoop55.target after 25)
    (by simp only [met_result, decide_eq_true_eq]) (by simp only [ready_result, decide_eq_true_eq])
    (edit_result block 9) (fun after => post_spec block after 9 25)

theorem result26 (block : Block) : (run block 10 26).value = MD4HostC5Replay55.host26 block := by
  unfold run MD4HostC5Replay55.host26
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4C5LowLoop55.target block 26) (MD4C5LowLoop55.guards block 10)
    (fun after => MD4HostC5Replay55.lowReplay block after 10 ∧ MD4C5LowLoop55.target after 26)
    (by simp only [met_result, decide_eq_true_eq]) (by simp only [ready_result, decide_eq_true_eq])
    (edit_result block 10) (fun after => post_spec block after 10 26)

theorem forward_bound (block : Block) (bit : BitVec 5) (index : Nat) : (run block bit index).forward ≤ 240 := by
  unfold run
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 37 8 8 187
    (met_forward block index).le (ready_forward block bit).le (edit_forward block bit).le
    (fun after => post_forward block after bit index)

theorem inverse_bound (block : Block) (bit : BitVec 5) (index : Nat) : (run block bit index).inverse ≤ 1 := by
  unfold run
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 1 0
    (met_inverse block index).le (ready_inverse block bit).le (edit_inverse block bit).le
    (fun after => post_inverse block after bit index)

end Cryptopals.MD4C5LowWork55
