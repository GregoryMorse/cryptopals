import MD4B5ReplayWork55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! Every skip, selector rejection, edit and post-rejection in all B5 branches. -/
namespace Cryptopals.MD4B5BranchWork55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Report := MD4StepWork55.Report (Option Block)

private theorem word_add_zero (word : Word) : word + (0 : Word) = word := by
  exact BitVec.add_zero word

attribute [local irreducible]
  MD4B5ReplayWork55.met28 MD4B5ReplayWork55.met29 MD4B5ReplayWork55.met31 MD4B5ReplayWork55.post
  MD4B5LocalWork55.readyM10 MD4B5LocalWork55.readyM11 MD4B5LocalWork55.editM10 MD4B5LocalWork55.editM11
  MD4ModificationCore.firstRoundPrefix MD4SecondRound55.secondPrefix
  MD4HostC5Replay55.first MD4HostC5Replay55.second

def run28 (block : Block) : Report :=
  MD4BooleanWork55.guarded (MD4B5ReplayWork55.met28 block)
    (fun _ => MD4B5LocalWork55.readyM10 block MD4B5M10Bit28Correction55.mask15)
    (fun _ => MD4B5LocalWork55.editM10 block ((1 : Word) <<< 4) MD4B5M10Bit28Correction55.mask15)
    (fun after => MD4B5ReplayWork55.post block after 28 0) block

def run29 (block : Block) : Report :=
  MD4BooleanWork55.guarded (MD4B5ReplayWork55.met29 block)
    (fun _ => MD4B5LocalWork55.readyM11 block) (fun _ => MD4B5LocalWork55.editM11 block)
    (fun after => MD4B5ReplayWork55.post block after 29 ((1 : Word) <<< 16)) block

def run31 (block : Block) : Report :=
  MD4BooleanWork55.guarded (MD4B5ReplayWork55.met31 block)
    (fun _ => MD4B5LocalWork55.readyM10 block MD4B5BitCorrection55.mask18)
    (fun _ => MD4B5LocalWork55.editM10 block ((1 : Word) <<< 7) MD4B5BitCorrection55.mask18)
    (fun after => MD4B5ReplayWork55.post block after 31 0) block

attribute [local irreducible] run28 run29 run31
  MD4HostB5Replay55.host28 MD4HostB5Replay55.host29 MD4HostB5Replay55.host31

theorem result28 (block : Block) : (run28 block).value = MD4HostB5Replay55.host28 block := by
  unfold run28 MD4HostB5Replay55.host28
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4B5Ordered55.b5Bit28Met block) (MD4B5M10Bit28Correction55.m10Guards28 block)
    (MD4HostB5Replay55.post28 block)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (MD4B5ReplayWork55.met28_result block))
    (MD4B5LocalWork55.ready28_spec block) (MD4B5LocalWork55.edit28_result block)
    (fun after => by simpa only [MD4HostB5Replay55.post28, word_add_zero] using
      MD4B5ReplayWork55.post_spec block after 28 0)

theorem result29 (block : Block) : (run29 block).value = MD4HostB5Replay55.host29 block := by
  unfold run29 MD4HostB5Replay55.host29
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4B5Ordered55.b5Bit29Met block) (MD4B5M11Production55.m11Guards block)
    (MD4HostB5Replay55.post29 block)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (MD4B5ReplayWork55.met29_result block))
    (MD4B5LocalWork55.ready29_spec block) (MD4B5LocalWork55.edit29_result block)
    (fun after => MD4B5ReplayWork55.post_spec block after 29 ((1 : Word) <<< 16))

theorem result31 (block : Block) : (run31 block).value = MD4HostB5Replay55.host31 block := by
  unfold run31 MD4HostB5Replay55.host31
  exact MD4BooleanWork55.guarded_result_iff _ _ _ _ _ _
    (MD4B5Ordered55.b5Bit31Met block) (MD4B5M10Correction55.m10Guards block)
    (MD4HostB5Replay55.post31 block)
    (MD4BooleanWork55.truth_of_eq_decide _ _ (MD4B5ReplayWork55.met31_result block))
    (MD4B5LocalWork55.ready31_spec block) (MD4B5LocalWork55.edit31_result block)
    (fun after => by simpa only [MD4HostB5Replay55.post31, word_add_zero] using
      MD4B5ReplayWork55.post_spec block after 31 0)

theorem forward28 (block : Block) : (run28 block).forward ≤ 190 := by
  unfold run28
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 39 17 0 134
    (MD4B5ReplayWork55.met28_forward block).le (MD4B5LocalWork55.ready_m10_forward block _).le
    (MD4B5LocalWork55.edit_m10_forward block _ _).le (fun after => MD4B5ReplayWork55.post_forward block after 28 0)

theorem forward29 (block : Block) : (run29 block).forward ≤ 179 := by
  unfold run29
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 20 25 0 134
    (MD4B5ReplayWork55.met29_forward block).le (MD4B5LocalWork55.ready_m11_forward block).le
    (MD4B5LocalWork55.edit_m11_forward block).le
    (fun after => MD4B5ReplayWork55.post_forward block after 29 ((1 : Word) <<< 16))

theorem forward31 (block : Block) : (run31 block).forward ≤ 171 := by
  unfold run31
  exact MD4BooleanWork55.guarded_forward _ _ _ _ _ 20 17 0 134
    (MD4B5ReplayWork55.met31_forward block).le (MD4B5LocalWork55.ready_m10_forward block _).le
    (MD4B5LocalWork55.edit_m10_forward block _ _).le (fun after => MD4B5ReplayWork55.post_forward block after 31 0)

theorem inverse28 (block : Block) : (run28 block).inverse ≤ 0 := by
  unfold run28
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 0 0
    (MD4B5ReplayWork55.met28_inverse block).le (MD4B5LocalWork55.ready_m10_inverse block _).le
    (MD4B5LocalWork55.edit_m10_inverse block _ _).le (fun after => MD4B5ReplayWork55.post_inverse block after 28 0)

theorem inverse29 (block : Block) : (run29 block).inverse ≤ 0 := by
  unfold run29
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 0 0
    (MD4B5ReplayWork55.met29_inverse block).le (MD4B5LocalWork55.ready_m11_inverse block).le
    (MD4B5LocalWork55.edit_m11_inverse block).le
    (fun after => MD4B5ReplayWork55.post_inverse block after 29 ((1 : Word) <<< 16))

theorem inverse31 (block : Block) : (run31 block).inverse ≤ 0 := by
  unfold run31
  exact MD4BooleanWork55.guarded_inverse _ _ _ _ _ 0 0 0 0
    (MD4B5ReplayWork55.met31_inverse block).le (MD4B5LocalWork55.ready_m10_inverse block _).le
    (MD4B5LocalWork55.edit_m10_inverse block _ _).le (fun after => MD4B5ReplayWork55.post_inverse block after 31 0)

end Cryptopals.MD4B5BranchWork55
