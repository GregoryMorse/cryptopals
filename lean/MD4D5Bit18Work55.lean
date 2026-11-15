import MD4BooleanWork55
import MD4SecondPrefixWork55
import MD4HostD5Replay55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Price the actual d5 bit-18 host branch, including rejected guards and
all replay checks. Conjunctions short-circuit and are bounded by their full
eager schedules. Units are forward/inverse MD4 word steps, not bit/control
or compiled CPU operations. -/
namespace Cryptopals.MD4D5Bit18Work55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev WordReport := MD4StepWork55.Report Word
abbrev CheckReport := MD4StepWork55.Report Bool
abbrev BlockReport := MD4StepWork55.Report Block

private instance replayedDecidable (block : Block) : Decidable (MD4D5M1Correction55.replayed block) := by
  unfold MD4D5M1Correction55.replayed
  infer_instance

attribute [local irreducible] MD4D5M1Correction55.correction firstRoundPrefix
  MD4SecondRound55.secondPrefix

def firstWord (block : Block) (count : Nat) : WordReport :=
  let state := MD4FirstRoundWork55.firstPrefix MD4.initial block count
  ⟨state.value[1], state.forward, state.inverse⟩

attribute [local irreducible] firstWord

theorem first_result (block : Block) (count : Nat) :
    (firstWord block count).value = (firstRoundPrefix MD4.initial block count)[1] := by
  simp only [firstWord, MD4FirstRoundWork55.prefix_result]

theorem first_forward (block : Block) (count : Nat) : (firstWord block count).forward = count := by
  simp only [firstWord, MD4FirstRoundWork55.prefix_forward]

theorem first_inverse (block : Block) (count : Nat) : (firstWord block count).inverse = 0 := by
  simp only [firstWord, MD4FirstRoundWork55.prefix_inverse]

def secondWord (block : Block) (count : Nat) : WordReport :=
  let state := MD4SecondPrefixWork55.run block count
  ⟨state.value[1], state.forward, state.inverse⟩

attribute [local irreducible] secondWord

theorem second_result (block : Block) (count : Nat) :
    (secondWord block count).value = (MD4SecondRound55.secondPrefix block count)[1] := by
  simp only [secondWord, MD4SecondPrefixWork55.result]

theorem second_forward (block : Block) (count : Nat) :
    (secondWord block count).forward = 16 + count := by
  simp only [secondWord, MD4SecondPrefixWork55.forward]

theorem second_inverse (block : Block) (count : Nat) : (secondWord block count).inverse = 0 := by
  simp only [secondWord, MD4SecondPrefixWork55.inverse]

theorem first_host_result (block : Block) (step : Nat) :
    (firstWord block (step + 1)).value = MD4HostC5Replay55.first block step := by
  unfold MD4HostC5Replay55.first
  exact first_result block (step + 1)

theorem second_host_result (block : Block) (step : Nat) :
    (secondWord block (step + 1)).value = MD4HostC5Replay55.second block step := by
  unfold MD4HostC5Replay55.second
  exact second_result block (step + 1)

attribute [local irreducible] MD4HostC5Replay55.first MD4HostC5Replay55.second


def signedM1 (block : Block) : WordReport :=
  let before := MD4FirstRoundWork55.firstPrefix MD4.initial block 1
  let output := forwardFirst before.value[0] before.value[1] before.value[2] before.value[3] block[1] 7
  let delta : Word := (1 : Word) <<< (6 : BitVec 5).toNat
  ⟨if output.getLsbD ((6 : BitVec 5) + 7).toNat then block[1] - delta else block[1] + delta,
    before.forward + 1, before.inverse⟩

attribute [local irreducible] signedM1

theorem signed_result (block : Block) : (signedM1 block).value = MD4D5M1Correction55.signedM1 block := by
  simp only [signedM1, MD4FirstRoundWork55.prefix_result, MD4D5M1Correction55.signedM1,
    MD4A6Correction55.signedM1, MD4A6Correction55.signedFirstWord]

theorem signed_forward (block : Block) : (signedM1 block).forward = 2 := by
  simp only [signedM1, MD4FirstRoundWork55.prefix_forward]

theorem signed_inverse (block : Block) : (signedM1 block).inverse = 0 := by
  simp only [signedM1, MD4FirstRoundWork55.prefix_inverse]


def compensated (block : Block) (word : Word) : WordReport :=
  let before := firstWord block 2
  ⟨if before.value.getLsbD 13 then word + MD4D5M1Correction55.mask
    else word - MD4D5M1Correction55.mask, before.forward, before.inverse⟩

attribute [local irreducible] compensated

theorem compensated_result (block : Block) (word : Word) :
    (compensated block word).value = MD4D5M1Correction55.compensatedWord block word := by
  simp only [compensated, first_result, MD4D5M1Correction55.compensatedWord]

theorem compensated_forward (block : Block) (word : Word) : (compensated block word).forward = 2 := by
  simp only [compensated, first_forward]

theorem compensated_inverse (block : Block) (word : Word) : (compensated block word).inverse = 0 := by
  simp only [compensated, first_inverse]

def correction (block : Block) : BlockReport :=
  let first := signedM1 block
  let fourth := compensated block block[4]
  let fifth := compensated block block[5]
  let changed1 := rewriteWord block ⟨0, by decide⟩ ⟨1, by decide⟩ first.value
  let changed4 := rewriteWord changed1 ⟨0, by decide⟩ ⟨4, by decide⟩ fourth.value
  ⟨rewriteWord changed4 ⟨0, by decide⟩ ⟨5, by decide⟩ fifth.value,
    first.forward + fourth.forward + fifth.forward, first.inverse + fourth.inverse + fifth.inverse⟩

attribute [local irreducible] correction

theorem correction_result (block : Block) : (correction block).value = MD4D5M1Correction55.correction block := by
  simp only [correction, signed_result, compensated_result, MD4D5M1Correction55.correction,
    MD4D5M1Correction55.changed4, MD4D5M1Correction55.changed1]

theorem correction_forward (block : Block) : (correction block).forward = 6 := by
  simp only [correction, signed_forward, compensated_forward]

theorem correction_inverse (block : Block) : (correction block).inverse = 0 := by
  simp only [correction, signed_inverse, compensated_inverse, Nat.zero_add]


def met (block : Block) : CheckReport :=
  MD4BooleanWork55.pair (secondWord block 2) (secondWord block 1)
    (fun left right => decide (left.getLsbD 18 = right.getLsbD 18))

attribute [local irreducible] met

theorem met_result (block : Block) : (met block).value = decide (MD4D5HighLoop55.bit18TargetMet block) := by
  simp only [met, MD4BooleanWork55.pair_result, second_result, MD4D5HighLoop55.bit18TargetMet]

theorem met_forward (block : Block) : (met block).forward = 35 := by
  simp only [met, MD4BooleanWork55.pair_forward, second_forward]

theorem met_inverse (block : Block) : (met block).inverse = 0 := by
  simp only [met, MD4BooleanWork55.pair_inverse, second_inverse, Nat.zero_add]


def selectorChecks (block : Block) : List (Unit → CheckReport) :=
  [fun _ => MD4BooleanWork55.test (firstWord block 1)
      (fun word => decide (word &&& MD4D5M1Correction55.mask = MD4.initial[1] &&& MD4D5M1Correction55.mask)),
   fun _ => MD4BooleanWork55.test (firstWord block 3)
      (fun word => decide (word &&& MD4D5M1Correction55.mask = 0)),
   fun _ => MD4BooleanWork55.test (firstWord block 4)
      (fun word => decide (word &&& MD4D5M1Correction55.mask = 0))]

def selector (block : Block) : CheckReport := MD4BooleanWork55.shortAll (selectorChecks block)

attribute [local irreducible] selector

theorem selector_result (block : Block) :
    (selector block).value = decide (MD4D5M1Correction55.selectorGuards block) := by
  simp only [selector, MD4BooleanWork55.short_all_result, MD4BooleanWork55.all_result,
    selectorChecks, List.map_cons, List.map_nil, List.all_cons, List.all_nil, id,
    MD4BooleanWork55.test_result, first_result, Bool.and_true,
    MD4D5M1Correction55.selectorGuards, Bool.decide_and]

theorem selector_forward (block : Block) : (selector block).forward ≤ 8 := by
  unfold selector
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (selectorChecks block)) ?_
  simp only [MD4BooleanWork55.all_forward, selectorChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.test_forward, first_forward]
  decide

theorem selector_inverse (block : Block) : (selector block).inverse ≤ 0 := by
  unfold selector
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (selectorChecks block)) ?_
  simp only [MD4BooleanWork55.all_inverse, selectorChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.test_inverse, first_inverse]
  decide


def replay (block : Block) (count : Nat) : CheckReport :=
  let changed := correction block
  let check := MD4BooleanWork55.pair (firstWord changed.value count) (firstWord block count)
    (fun left right => decide (left = right))
  ⟨check.value, changed.forward + check.forward, changed.inverse + check.inverse⟩

attribute [local irreducible] replay

theorem replay_result (block : Block) (count : Nat) :
    (replay block count).value = decide
      ((firstRoundPrefix MD4.initial (MD4D5M1Correction55.correction block) count)[1] =
        (firstRoundPrefix MD4.initial block count)[1]) := by
  simp only [replay, MD4BooleanWork55.pair_result, first_result, correction_result]

theorem replay_forward (block : Block) (count : Nat) : (replay block count).forward = 6 + 2 * count := by
  simp only [replay, MD4BooleanWork55.pair_forward, first_forward, correction_forward]
  omega

theorem replay_inverse (block : Block) (count : Nat) : (replay block count).inverse = 0 := by
  simp only [replay, MD4BooleanWork55.pair_inverse, first_inverse, correction_inverse, Nat.zero_add]

def replayChecks (block : Block) : List (Unit → CheckReport) :=
  [fun _ => replay block 3, fun _ => replay block 4, fun _ => replay block 5, fun _ => replay block 6]

def replayed (block : Block) : CheckReport := MD4BooleanWork55.shortAll (replayChecks block)

attribute [local irreducible] replayed

theorem replayed_result (block : Block) : (replayed block).value = decide (MD4D5M1Correction55.replayed block) := by
  simp only [replayed, MD4BooleanWork55.short_all_result, MD4BooleanWork55.all_result,
    replayChecks, List.map_cons, List.map_nil, List.all_cons, List.all_nil, id, replay_result,
    Bool.and_true, MD4D5M1Correction55.replayed, Bool.decide_and]

theorem replayed_forward (block : Block) : (replayed block).forward ≤ 60 := by
  unfold replayed
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (replayChecks block)) ?_
  simp only [MD4BooleanWork55.all_forward, replayChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, replay_forward]
  decide

theorem replayed_inverse (block : Block) : (replayed block).inverse ≤ 0 := by
  unfold replayed
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (replayChecks block)) ?_
  simp only [MD4BooleanWork55.all_inverse, replayChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, replay_inverse]
  decide


def postChecks (before after : Block) : List (Unit → CheckReport) :=
  [fun _ => MD4BooleanWork55.pair (firstWord after 2) (firstWord before 2)
      (fun left right => decide (left ^^^ right = MD4D5M1Correction55.mask)),
   fun _ => replayed before,
   fun _ => MD4BooleanWork55.pair (secondWord after 1) (secondWord before 1)
      (fun left right => decide (left = right)),
   fun _ => MD4BooleanWork55.pair (secondWord before 2) (secondWord after 2)
      (fun left right => decide ((left ^^^ right) &&& ((1 : Word) <<< 18) ≠ 0)),
   fun _ => met after]

def post (before after : Block) : CheckReport := MD4BooleanWork55.shortAll (postChecks before after)

attribute [local irreducible] post


theorem post_spec (before after : Block) :
    (post before after).value = true ↔ MD4HostD5Replay55.post before after := by
  unfold post postChecks MD4HostD5Replay55.post
  rw [MD4BooleanWork55.short_all_five_spec]
  refine and_congr ?_ (and_congr ?_ (and_congr ?_ (and_congr ?_ ?_)))
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (first_host_result after 1) (first_host_result before 1)
  · exact MD4BooleanWork55.truth_of_eq_decide _ _ (replayed_result before)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result after 0) (second_host_result before 0)
  · exact MD4BooleanWork55.pair_spec _ _ _ _ _ (second_host_result before 1) (second_host_result after 1)
  · exact MD4BooleanWork55.truth_of_eq_decide _ _ (met_result after)


theorem post_forward (before after : Block) : (post before after).forward ≤ 169 := by
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_forward (postChecks before after)) ?_
  have replayBound := replayed_forward before
  simp only [MD4BooleanWork55.all_forward, postChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_forward, first_forward,
    second_forward, met_forward]
  omega

theorem post_inverse (before after : Block) : (post before after).inverse ≤ 0 := by
  unfold post
  refine Nat.le_trans (MD4BooleanWork55.short_all_inverse (postChecks before after)) ?_
  have replayBound := replayed_inverse before
  simp only [MD4BooleanWork55.all_inverse, postChecks, List.map_cons, List.map_nil,
    List.sum_cons, List.sum_nil, MD4BooleanWork55.pair_inverse, first_inverse,
    second_inverse, met_inverse]
  omega


def run (block : Block) : MD4StepWork55.Report (Option Block) :=
  MD4BooleanWork55.guarded (met block) (fun _ => selector block) (fun _ => correction block)
    (post block) block

attribute [local irreducible] run
  MD4HostD5Replay55.hostBit18 MD4D5HighLoop55.bit18TargetMet
  MD4D5M1Correction55.selectorGuards MD4HostD5Replay55.post

theorem result (block : Block) : (run block).value = MD4HostD5Replay55.hostBit18 block := by
  unfold run MD4HostD5Replay55.hostBit18
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4D5HighLoop55.bit18TargetMet block) (MD4D5M1Correction55.selectorGuards block)
    (MD4HostD5Replay55.post block)
    (by simp only [met_result, decide_eq_true_eq])
    (by simp only [selector_result, decide_eq_true_eq]) (correction_result block) (post_spec block)


theorem forward_bound (block : Block) : (run block).forward ≤ 218 := by
  unfold run
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 35 8 6 169
    (met_forward block).le (selector_forward block) (correction_forward block).le (post_forward block)

theorem inverse_bound (block : Block) : (run block).inverse ≤ 0 := by
  unfold run
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 0 0
    (met_inverse block).le (selector_inverse block) (correction_inverse block).le (post_inverse block)

end Cryptopals.MD4D5Bit18Work55
