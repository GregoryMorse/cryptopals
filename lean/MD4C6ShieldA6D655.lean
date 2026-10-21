import MD4C6ShieldB555
import MD4D6A6Shield55

set_option autoImplicit false

namespace Cryptopals.MD4C6ShieldA6D655

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4StateShift55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

private def b3Word (block : Block) : Word :=
  (firstRoundPrefix Cryptopals.MD4.initial block 12)[1]

theorem signed_a6_preserves_b3 (block : Block) (bit : BitVec 5)
    (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit) :
    b3Word (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) =
      b3Word block := by
  have stable :=
    (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
      block bit shield).1
  have joined := Cryptopals.MD4A6Correction55.repair_m1_rejoins_at_d2
    block (Cryptopals.MD4A6Correction55.signedM1 block bit) stable
  have throughB3 : firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit) 12 =
      firstRoundPrefix Cryptopals.MD4.initial block 12 := by
    simpa [Cryptopals.MD4A6Correction55.naitoSignedA6Candidate] using
      first_round_rejoin_continues_from Cryptopals.MD4.initial
        (Cryptopals.MD4A6Correction55.repairM1ForA6 block
          (Cryptopals.MD4A6Correction55.signedM1 block bit))
        block 6 6 (by decide) joined (fun step later =>
          Cryptopals.MD4A6Correction55.repair_m1_keeps_other_word
            block (Cryptopals.MD4A6Correction55.signedM1 block bit)
            step (by omega))
  exact congrArg (fun state : Cryptopals.MD4.State => state[1]) throughB3

theorem checked_a6_preserves_b3 (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (accepted : Cryptopals.MD4A6Ordered55.correctA6Checked
      block bit wanted = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4A6Ordered55.correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted; exact signed_a6_preserves_b3 block bit shield

private theorem compose_three_preserves_value {α β : Type}
    (value : α → β) (first second third : α → Option α)
    (firstKeeps : ∀ x y, first x = some y → value y = value x)
    (secondKeeps : ∀ x y, second x = some y → value y = value x)
    (thirdKeeps : ∀ x y, third x = some y → value y = value x)
    (input final : α)
    (accepted : Cryptopals.MD4B5Ordered55.composeThree
      first second third input = some final) :
    value final = value input := by
  unfold Cryptopals.MD4B5Ordered55.composeThree at accepted
  cases hfirst : first input with
  | none => simp [hfirst] at accepted
  | some afterFirst =>
      cases hsecond : second afterFirst with
      | none => simp [hfirst, hsecond] at accepted
      | some afterSecond =>
          cases hthird : third afterSecond with
          | none => simp [hfirst, hsecond, hthird] at accepted
          | some result =>
              simp [hfirst, hsecond, hthird] at accepted
              cases accepted
              exact (thirdKeeps afterSecond final hthird).trans
                ((secondKeeps afterFirst afterSecond hsecond).trans
                  (firstKeeps input afterFirst hfirst))

theorem run_a6_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4A6Ordered55.runA6Checked block = some final) :
    b3Word final = b3Word block := by
  apply compose_three_preserves_value b3Word
    (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
      current (25#5) true)
    (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
      current (26#5) false)
    (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
      current (28#5) true)
    (fun x y h => checked_a6_preserves_b3 x y (25#5) true h)
    (fun x y h => checked_a6_preserves_b3 x y (26#5) false h)
    (fun x y h => checked_a6_preserves_b3 x y (28#5) true h)
    block final
  exact accepted

theorem signed_d6_preserves_b3 (block : Block)
    (shield : Cryptopals.MD4D6Ordered55.b2Shield block) :
    b3Word (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) =
      b3Word block := by
  have stable :=
    (Cryptopals.MD4D6Correction55.naito_signed_d6_preserves_a6
      block shield).1
  have joined := Cryptopals.MD4SkippedRepair55.rejoins
    block ⟨5, by decide⟩
      (Cryptopals.MD4D6Correction55.signedM5 block) stable
  have throughB3 : firstRoundPrefix Cryptopals.MD4.initial
      (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block) 12 =
      firstRoundPrefix Cryptopals.MD4.initial block 12 := by
    simpa [Cryptopals.MD4D6Correction55.naitoSignedD6Candidate,
      Cryptopals.MD4D6Correction55.repairM5ForD6] using
      first_round_rejoin_continues_from Cryptopals.MD4.initial
        (Cryptopals.MD4D6Correction55.repairM5ForD6 block
          (Cryptopals.MD4D6Correction55.signedM5 block))
        block 10 2 (by decide) joined (fun step later =>
          Cryptopals.MD4D6Correction55.repair_m5_keeps_other_word
            block (Cryptopals.MD4D6Correction55.signedM5 block)
            step (by omega))
  exact congrArg (fun state : Cryptopals.MD4.State => state[1]) throughB3

theorem checked_d6_preserves_b3 (block final : Block)
    (accepted : Cryptopals.MD4D6Ordered55.correctD6Checked block = some final) :
    b3Word final = b3Word block := by
  unfold Cryptopals.MD4D6Ordered55.correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted; exact signed_d6_preserves_b3 block shield

theorem a6_d6_preserve_c6_shields (block afterA6 final : Block)
    (ranA6 : Cryptopals.MD4A6Ordered55.runA6Checked block = some afterA6)
    (ranD6 : Cryptopals.MD4D6Ordered55.correctD6Checked afterA6 = some final)
    (shields : Cryptopals.MD4C6Ordered55.allC6LowShields block) :
    Cryptopals.MD4C6Ordered55.allC6LowShields final := by
  have same : b3Word final = b3Word block :=
    (checked_d6_preserves_b3 afterA6 final ranD6).trans
      (run_a6_preserves_b3 block afterA6 ranA6)
  unfold Cryptopals.MD4C6Ordered55.allC6LowShields
    Cryptopals.MD4C6Ordered55.b3Shield at shields ⊢
  rw [show (firstRoundPrefix Cryptopals.MD4.initial final 12)[1] =
    (firstRoundPrefix Cryptopals.MD4.initial block 12)[1] from same]
  exact shields

end Cryptopals.MD4C6ShieldA6D655
