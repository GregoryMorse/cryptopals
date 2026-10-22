import MD4C6Ordered55

set_option autoImplicit false

namespace Cryptopals.MD4C6Ordered55

open Cryptopals.MD4SecondRound55

def allC6LowShields (block : Block) : Prop :=
  b3Shield block (28#5) ∧ b3Shield block (29#5)

def allC6LowTargets (block : Block) : Prop :=
  c6BitMet block (28#5) true ∧ c6BitMet block (29#5) false

private def composeTwo {α : Type} (first second : α → Option α)
    (value : α) : Option α :=
  (first value).bind second

private theorem compose_two_accepts {α : Type} (first second : α → Option α)
    (value middle result : α)
    (acceptedFirst : first value = some middle)
    (acceptedSecond : second middle = some result) :
    composeTwo first second value = some result := by
  simp [composeTwo, acceptedFirst, acceptedSecond]

private theorem compose_two_preserves {α : Type} (first second : α → Option α)
    (relation : α → α → Prop)
    (transitive : ∀ x y z, relation x y → relation y z → relation x z)
    (firstKeeps : ∀ x y, first x = some y → relation y x)
    (secondKeeps : ∀ x y, second x = some y → relation y x)
    (initial final : α)
    (accepted : composeTwo first second initial = some final) :
    relation final initial := by
  unfold composeTwo at accepted
  cases firstResult : first initial with
  | none => simp [firstResult] at accepted
  | some middle =>
      have secondResult : second middle = some final := by
        simpa [firstResult] using accepted
      exact transitive final middle initial
        (secondKeeps middle final secondResult)
        (firstKeeps initial middle firstResult)

def runC6LowChecked (block : Block) : Option Block :=
  composeTwo
    (fun current => correctC6Checked current (28#5) true)
    (fun current => correctC6Checked current (29#5) false) block

def hostC6LowRun (block : Block) : Block :=
  let after28 := hostC6LowStep block (28#5) true
  hostC6LowStep after28 (29#5) false

theorem checked_run_eq_host_of_shields (block : Block)
    (shields : allC6LowShields block) :
    runC6LowChecked block = some (hostC6LowRun block) := by
  let after28 := hostC6LowStep block (28#5) true
  have first : correctC6Checked block (28#5) true = some after28 :=
    checked_eq_host_of_shield block (28#5) true shields.1
  have shield29 : b3Shield after28 (29#5) :=
    checked_preserves_later_shield block after28 (28#5) (29#5)
      true shields.2 first
  have second : correctC6Checked after28 (29#5) false =
      some (hostC6LowStep after28 (29#5) false) :=
    checked_eq_host_of_shield after28 (29#5) false shield29
  change composeTwo
    (fun current => correctC6Checked current (28#5) true)
    (fun current => correctC6Checked current (29#5) false) block =
      some (hostC6LowStep after28 (29#5) false)
  exact compose_two_accepts _ _ block after28 _ first second

theorem run_c6_low_preserves_through_c5 (block final : Block)
    (accepted : runC6LowChecked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  exact compose_two_preserves
    (fun current => correctC6Checked current (28#5) true)
    (fun current => correctC6Checked current (29#5) false)
    (fun after before => secondPrefix after 3 = secondPrefix before 3)
    (fun _ _ _ first second => first.trans second)
    (fun before after => checked_preserves_through_c5
      before after (28#5) true (Or.inl rfl))
    (fun before after => checked_preserves_through_c5
      before after (29#5) false (Or.inr rfl))
    block final accepted

theorem run_c6_low_preserves_first_round (block final : Block)
    (accepted : runC6LowChecked block = some final) :
    Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial final 16 =
      Cryptopals.MD4ModificationCore.firstRoundPrefix
        Cryptopals.MD4.initial block 16 := by
  exact compose_two_preserves
    (fun current => correctC6Checked current (28#5) true)
    (fun current => correctC6Checked current (29#5) false)
    (fun after before => Cryptopals.MD4ModificationCore.firstRoundPrefix
      Cryptopals.MD4.initial after 16 =
        Cryptopals.MD4ModificationCore.firstRoundPrefix
          Cryptopals.MD4.initial before 16)
    (fun _ _ _ first second => first.trans second)
    (fun before after => checked_preserves_first_round
      before after (28#5) true (Or.inl rfl))
    (fun before after => checked_preserves_first_round
      before after (29#5) false (Or.inr rfl))
    block final accepted

theorem ready_run_c6_low (block : Block) (shields : allC6LowShields block) :
    ∃ final, runC6LowChecked block = some final ∧
      allC6LowTargets final ∧ secondPrefix final 6 = secondPrefix block 6 := by
  obtain ⟨after28, first⟩ := checked_accepts_shielded
    block (28#5) true shields.1
  have nextShield := checked_preserves_later_shield block after28
    (28#5) (29#5) true shields.2 first
  obtain ⟨final, second⟩ := checked_accepts_shielded
    after28 (29#5) false nextShield
  have target28 := checked_meets_target block after28 (28#5) true
    (Or.inl rfl) first
  have target29 := checked_meets_target after28 final (29#5) false
    (Or.inr rfl) second
  have still28 : c6BitMet final (28#5) true := by
    unfold c6BitMet at target28 ⊢
    have sameC := checked29_preserves_bit28 after28 final false second
    have sameD := checked_preserves_through_d6 after28 final (29#5) false
      (Or.inr rfl) second
    simpa only [show (28#5 : BitVec 5).toNat = 28 by decide,
      sameC, sameD] using target28
  have ran : runC6LowChecked block = some final := by
    exact compose_two_accepts
      (fun current => correctC6Checked current (28#5) true)
      (fun current => correctC6Checked current (29#5) false)
      block after28 final first second
  exact ⟨final, ran, ⟨still28, target29⟩,
    (checked_preserves_through_d6 after28 final (29#5) false
      (Or.inr rfl) second).trans
      (checked_preserves_through_d6 block after28 (28#5) true
        (Or.inl rfl) first)⟩

/-- Expose both accepted edits to invariant proofs for the later bit-31
    branch, while retaining the verified low targets and d6 prefix. -/
theorem ready_run_c6_low_stages (block : Block)
    (shields : allC6LowShields block) :
    ∃ after28 final,
      correctC6Checked block (28#5) true = some after28 ∧
      correctC6Checked after28 (29#5) false = some final ∧
      runC6LowChecked block = some final ∧
      allC6LowTargets final ∧
      secondPrefix final 6 = secondPrefix block 6 := by
  obtain ⟨after28, first⟩ := checked_accepts_shielded
    block (28#5) true shields.1
  have nextShield := checked_preserves_later_shield block after28
    (28#5) (29#5) true shields.2 first
  obtain ⟨final, second⟩ := checked_accepts_shielded
    after28 (29#5) false nextShield
  have target28 := checked_meets_target block after28 (28#5) true
    (Or.inl rfl) first
  have target29 := checked_meets_target after28 final (29#5) false
    (Or.inr rfl) second
  have still28 : c6BitMet final (28#5) true := by
    unfold c6BitMet at target28 ⊢
    have sameC := checked29_preserves_bit28 after28 final false second
    have sameD := checked_preserves_through_d6 after28 final (29#5) false
      (Or.inr rfl) second
    simpa only [show (28#5 : BitVec 5).toNat = 28 by decide,
      sameC, sameD] using target28
  have ran : runC6LowChecked block = some final := by
    exact compose_two_accepts
      (fun current => correctC6Checked current (28#5) true)
      (fun current => correctC6Checked current (29#5) false)
      block after28 final first second
  exact ⟨after28, final, first, second, ran, ⟨still28, target29⟩,
    (checked_preserves_through_d6 after28 final (29#5) false
      (Or.inr rfl) second).trans
      (checked_preserves_through_d6 block after28 (28#5) true
        (Or.inl rfl) first)⟩

end Cryptopals.MD4C6Ordered55
