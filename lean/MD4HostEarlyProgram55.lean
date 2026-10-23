import MD4HostD5Replay55
import MD4HostB5Replay55
import MD4C6ShieldSource55
import MD4B5OrderedCompletion55

set_option autoImplicit false
set_option maxHeartbeats 2200000

/-! Compose the early host guards before importing the large Wang
collision proof. This keeps the construction and kernel proof separate
from its final digest-soundness application. -/
namespace Cryptopals.MD4HostEarlyProgram55

abbrev Block := Vector (BitVec 32) 16

def beforeC5 (initial : Block) : Option Block :=
  let firstRound := MD4FirstMiddleTail55.firstRoundSource initial
  let afterA5 := MD4A5FullLoop55.runA5 firstRound
  (MD4HostD5Replay55.hostBit18 afterA5).map MD4D5HighLoop55.runHighD5

theorem before_c5_eq_source (initial : Block) : beforeC5 initial=some (MD4C6ShieldSource55.beforeC5Source initial) := by
  have prepared := (MD4FirstMiddleTail55.full_first_round_guards initial).1
  have afterA5 := MD4A5FullLoop55.run_a5_preserves_prepared _ prepared
  dsimp only [beforeC5]
  rw [MD4HostD5Replay55.host_bit18_eq_model_of_guard _ afterA5.1]
  rfl

def chain {α : Type} : List (α → Option α) → α → Option α
  | [], value => some value
  | [step], value => step value
  | step::next::rest, value => (step value).bind (chain (next::rest))

def c5 (block : Block) : Option Block :=
  chain [MD4HostC5Replay55.host25,MD4HostC5Replay55.host26,MD4HostC5Replay55.host28,
    MD4HostC5Replay55.host29,MD4HostC5Replay55.host30,MD4HostC5Replay55.host31] block

def checkedC5 (block : Block) : Option Block :=
  (MD4C5LowLoop55.correct25Checked block).bind fun after25 =>
  (MD4C5LowLoop55.correct26Checked after25).bind fun after26 =>
  (MD4C5LowTo28.correct28Checked after26).bind fun after28 =>
  MD4C5M14Tail55.correct31Checked (MD4C5M8Loop55.runSignedM8Tail after28)

theorem chain_six_with_two_pure {α : Type} (a b c f : α → Option α) (d e : α → α) (input : α) :
    chain [a,b,c,(fun value => some (d value)),(fun value => some (e value)),f] input=
      (a input).bind (fun first => (b first).bind (fun second => (c second).bind (fun third => f (e (d third))))) := by
  simp only [chain,Option.bind_some]

theorem c5_eq_checked (block : Block) : c5 block=checkedC5 block := by
  have h25 : MD4HostC5Replay55.host25=MD4C5LowLoop55.correct25Checked := funext MD4HostC5Replay55.host25_eq_checked
  have h26 : MD4HostC5Replay55.host26=MD4C5LowLoop55.correct26Checked := funext MD4HostC5Replay55.host26_eq_checked
  have h28 : MD4HostC5Replay55.host28=MD4C5LowTo28.correct28Checked := funext MD4HostC5Replay55.host28_eq_checked
  have h29 : MD4HostC5Replay55.host29=(fun block => some (MD4C5M8Loop55.correct29IfNeeded block)) := funext MD4HostC5Replay55.host29_eq_model
  have h30 : MD4HostC5Replay55.host30=(fun block => some (MD4C5M8Loop55.correct30IfNeeded block)) := funext MD4HostC5Replay55.host30_eq_model
  have h31 : MD4HostC5Replay55.host31=MD4C5M14Tail55.correct31Checked := funext MD4HostC5Replay55.host31_eq_checked
  have steps :
      [MD4HostC5Replay55.host25,MD4HostC5Replay55.host26,MD4HostC5Replay55.host28,
        MD4HostC5Replay55.host29,MD4HostC5Replay55.host30,MD4HostC5Replay55.host31]=
      [MD4C5LowLoop55.correct25Checked,MD4C5LowLoop55.correct26Checked,MD4C5LowTo28.correct28Checked,
        (fun block => some (MD4C5M8Loop55.correct29IfNeeded block)),
        (fun block => some (MD4C5M8Loop55.correct30IfNeeded block)),MD4C5M14Tail55.correct31Checked] :=
    congrArg₂ List.cons h25 (congrArg₂ List.cons h26 (congrArg₂ List.cons h28
      (congrArg₂ List.cons h29 (congrArg₂ List.cons h30 (congrArg₂ List.cons h31 rfl)))))
  have normal := chain_six_with_two_pure MD4C5LowLoop55.correct25Checked MD4C5LowLoop55.correct26Checked
    MD4C5LowTo28.correct28Checked MD4C5M14Tail55.correct31Checked
    MD4C5M8Loop55.correct29IfNeeded MD4C5M8Loop55.correct30IfNeeded block
  exact (congrArg (fun stages : List (Block → Option Block) => chain stages block) steps).trans normal

theorem c5_of_stages (block final : Block) (stages : MD4C6ShieldSource55.c5Stages block final) : c5 block=some final := by
  obtain ⟨after25,after26,after28,h25,h26,h28,h31⟩ := stages
  rw [c5_eq_checked]
  unfold checkedC5
  rw [h25,Option.bind_some,h26,Option.bind_some,h28,Option.bind_some,h31]

def b5 (block : Block) : Option Block :=
  (MD4HostB5Replay55.host28 block).bind fun after28 =>
  (MD4HostB5Replay55.host29 after28).bind MD4HostB5Replay55.host31

theorem b5_eq_checked (block : Block) : b5 block=MD4B5Ordered55.runB5Checked block := by
  simp only [b5,MD4HostB5Replay55.host28_eq_checked,MD4HostB5Replay55.host29_eq_checked,
    MD4HostB5Replay55.host31_eq_checked,MD4B5Ordered55.runB5Checked,MD4B5Ordered55.composeThree]

end Cryptopals.MD4HostEarlyProgram55
