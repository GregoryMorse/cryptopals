import MD4A6SignedBit55
import MD4B5OrderedCompletion55

set_option autoImplicit false

namespace Cryptopals.MD4A6Ordered55

open Cryptopals.MD4ModificationCore
open Cryptopals.MD4SecondRound55

abbrev Word := BitVec 32
abbrev Block := Vector Word 16

def a6BitMet (block : Block) (bit : BitVec 5) (wanted : Bool) : Prop :=
  (secondPrefix block 5)[1].getLsbD (bit.toNat + 3) = wanted

instance (block : Block) (bit : BitVec 5) (wanted : Bool) :
    Decidable (a6BitMet block bit wanted) := by
  unfold a6BitMet
  infer_instance

def b1Shield (block : Block) (bit : BitVec 5) : Prop :=
  (firstRoundPrefix Cryptopals.MD4.initial block 4)[1].getLsbD
    (bit + 7).toNat = true

instance (block : Block) (bit : BitVec 5) :
    Decidable (b1Shield block bit) := by
  unfold b1Shield
  infer_instance

/-- The source tests the current a6 bit, skips if correct, performs the
    signed m1/m2/m3/m5 repair when b1 shields a2, and otherwise rejects. -/
def correctA6Checked (block : Block) (bit : BitVec 5)
    (wanted : Bool) : Option Block :=
  if a6BitMet block bit wanted then some block
  else if b1Shield block bit then
    some (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
  else none

/-- The active Python/C# branch omits the commented-out shield rejection. -/
def hostA6Step (block : Block) (bit : BitVec 5) (wanted : Bool) : Block :=
  if a6BitMet block bit wanted then block
  else Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit

/-- Once the earlier round supplies the shield, omitting that rejection is
    valid for every block, including both skip and correction branches. -/
theorem checked_eq_host_of_shield (block : Block) (bit : BitVec 5)
    (wanted : Bool) (shield : b1Shield block bit) :
    correctA6Checked block bit wanted = some (hostA6Step block bit wanted) := by
  by_cases met : a6BitMet block bit wanted
  · simp [correctA6Checked, hostA6Step, met]
  · simp [correctA6Checked, hostA6Step, met, shield]

theorem signed_candidate_meets_target (block : Block) (bit : BitVec 5)
    (wanted : Bool)
    (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (shield : b1Shield block bit)
    (missing : ¬ a6BitMet block bit wanted) :
    a6BitMet
      (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
      bit wanted := by
  unfold a6BitMet at missing ⊢
  rw [Cryptopals.MD4A6SignedBit55.signed_candidate_flips_a6_bit
    block bit valid shield]
  cases current : (secondPrefix block 5)[1].getLsbD (bit.toNat + 3) <;>
    cases wanted <;> simp_all

theorem checked_meets_target (block final : Block) (bit : BitVec 5)
    (wanted : Bool)
    (valid : bit = 25#5 ∨ bit = 26#5 ∨ bit = 28#5)
    (accepted : correctA6Checked block bit wanted = some final) :
    a6BitMet final bit wanted := by
  unfold correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact met
  · cases accepted
    exact signed_candidate_meets_target block bit wanted valid shield met

theorem checked_accepts_shielded (block : Block) (bit : BitVec 5)
    (wanted : Bool) (shield : b1Shield block bit) :
    ∃ final, correctA6Checked block bit wanted = some final := by
  by_cases met : a6BitMet block bit wanted
  · exact ⟨block, by simp [correctA6Checked, met]⟩
  · exact ⟨Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit,
      by simp [correctA6Checked, met, shield]⟩

theorem checked_preserves_through_b5 (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (accepted : correctA6Checked block bit wanted = some final) :
    secondPrefix final 4 = secondPrefix block 4 := by
  unfold correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    rfl
  · cases accepted
    exact (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
      block bit shield).2.2

theorem checked_preserves_through_c5 (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (accepted : correctA6Checked block bit wanted = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  unfold correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    exact Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_c5
      block bit shield

theorem checked_preserves_first_round (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (accepted : correctA6Checked block bit wanted = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  unfold correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted; rfl
  · cases accepted
    exact (Cryptopals.MD4A6Correction55.naito_signed_a6_preserves_b5
      block bit shield).2.1

theorem checked_preserves_b1 (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (accepted : correctA6Checked block bit wanted = some final) :
    (firstRoundPrefix Cryptopals.MD4.initial final 4)[1] =
      (firstRoundPrefix Cryptopals.MD4.initial block 4)[1] := by
  unfold correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    rfl
  · cases accepted
    exact Cryptopals.MD4A6Correction55.repair_m1_restores_b1 block
      (Cryptopals.MD4A6Correction55.signedM1 block bit)

theorem checked_preserves_shield (block final : Block)
    (bit : BitVec 5) (wanted : Bool) (later : BitVec 5)
    (shield : b1Shield block later)
    (accepted : correctA6Checked block bit wanted = some final) :
    b1Shield final later := by
  unfold b1Shield at shield ⊢
  rw [checked_preserves_b1 block final bit wanted accepted]
  exact shield

theorem checked_preserves_lower (block final : Block)
    (bit : BitVec 5) (wanted : Bool) (lower : Nat)
    (positions : (bit.toNat = 26 ∧ lower = 25) ∨
      (bit.toNat = 28 ∧ (lower = 25 ∨ lower = 26)))
    (accepted : correctA6Checked block bit wanted = some final) :
    (secondPrefix final 5)[1].getLsbD (lower + 3) =
      (secondPrefix block 5)[1].getLsbD (lower + 3) := by
  unfold correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    rfl
  · cases accepted
    exact Cryptopals.MD4A6SignedBit55.signed_candidate_preserves_lower
      block bit lower positions shield

def allA6Shields (block : Block) : Prop :=
  b1Shield block (25#5) ∧ b1Shield block (26#5) ∧
    b1Shield block (28#5)

def allA6Targets (block : Block) : Prop :=
  a6BitMet block (25#5) true ∧ a6BitMet block (26#5) false ∧
    a6BitMet block (28#5) true

def runA6Checked (block : Block) : Option Block :=
  Cryptopals.MD4B5Ordered55.composeThree
    (fun current => correctA6Checked current (25#5) true)
    (fun current => correctA6Checked current (26#5) false)
    (fun current => correctA6Checked current (28#5) true) block

/-- The three source corrections in the exact Python/C# loop order. -/
def hostA6Run (block : Block) : Block :=
  let after28 := hostA6Step block (25#5) true
  let after29 := hostA6Step after28 (26#5) false
  hostA6Step after29 (28#5) true

/-- All three omitted host shield checks are justified by the prepared
    first-round state, and each correction preserves the later shields. -/
theorem checked_run_eq_host_of_shields (block : Block)
    (shields : allA6Shields block) :
    runA6Checked block = some (hostA6Run block) := by
  let after28 := hostA6Step block (25#5) true
  let after29 := hostA6Step after28 (26#5) false
  have first : correctA6Checked block (25#5) true = some after28 :=
    checked_eq_host_of_shield block (25#5) true shields.1
  have shield29 : b1Shield after28 (26#5) :=
    checked_preserves_shield block after28 (25#5) true (26#5)
      shields.2.1 first
  have shield31After28 : b1Shield after28 (28#5) :=
    checked_preserves_shield block after28 (25#5) true (28#5)
      shields.2.2 first
  have second : correctA6Checked after28 (26#5) false = some after29 :=
    checked_eq_host_of_shield after28 (26#5) false shield29
  have shield31 : b1Shield after29 (28#5) :=
    checked_preserves_shield after28 after29 (26#5) false (28#5)
      shield31After28 second
  have third : correctA6Checked after29 (28#5) true =
      some (hostA6Step after29 (28#5) true) :=
    checked_eq_host_of_shield after29 (28#5) true shield31
  change Cryptopals.MD4B5Ordered55.composeThree
    (fun current => correctA6Checked current (25#5) true)
    (fun current => correctA6Checked current (26#5) false)
    (fun current => correctA6Checked current (28#5) true) block =
      some (hostA6Step after29 (28#5) true)
  exact Cryptopals.MD4B5Ordered55.compose_three_accepts
    _ _ _ block after28 after29 _ first second third

/-- The accepted three-branch a6 run leaves every c5 and b5 path bit
    unchanged, regardless of which branches needed correction. -/
theorem run_a6_preserves_through_b5 (block final : Block)
    (accepted : runA6Checked block = some final) :
    secondPrefix final 4 = secondPrefix block 4 := by
  exact Cryptopals.MD4B5Ordered55.compose_three_preserves
    (fun current => correctA6Checked current (25#5) true)
    (fun current => correctA6Checked current (26#5) false)
    (fun current => correctA6Checked current (28#5) true)
    (fun after before => secondPrefix after 4 = secondPrefix before 4)
    (fun _ _ _ first second => first.trans second)
    (fun before after => checked_preserves_through_b5 before after (25#5) true)
    (fun before after => checked_preserves_through_b5 before after (26#5) false)
    (fun before after => checked_preserves_through_b5 before after (28#5) true)
    block final accepted

theorem run_a6_preserves_through_c5 (block final : Block)
    (accepted : runA6Checked block = some final) :
    secondPrefix final 3 = secondPrefix block 3 := by
  exact Cryptopals.MD4B5Ordered55.compose_three_preserves
    (fun current => correctA6Checked current (25#5) true)
    (fun current => correctA6Checked current (26#5) false)
    (fun current => correctA6Checked current (28#5) true)
    (fun after before => secondPrefix after 3 = secondPrefix before 3)
    (fun _ _ _ first second => first.trans second)
    (fun before after => checked_preserves_through_c5
      before after (25#5) true)
    (fun before after => checked_preserves_through_c5
      before after (26#5) false)
    (fun before after => checked_preserves_through_c5
      before after (28#5) true)
    block final accepted

theorem run_a6_preserves_first_round (block final : Block)
    (accepted : runA6Checked block = some final) :
    firstRoundPrefix Cryptopals.MD4.initial final 16 =
      firstRoundPrefix Cryptopals.MD4.initial block 16 := by
  exact Cryptopals.MD4B5Ordered55.compose_three_preserves
    (fun current => correctA6Checked current (25#5) true)
    (fun current => correctA6Checked current (26#5) false)
    (fun current => correctA6Checked current (28#5) true)
    (fun after before => firstRoundPrefix Cryptopals.MD4.initial after 16 =
      firstRoundPrefix Cryptopals.MD4.initial before 16)
    (fun _ _ _ first second => first.trans second)
    (fun before after => checked_preserves_first_round
      before after (25#5) true)
    (fun before after => checked_preserves_first_round
      before after (26#5) false)
    (fun before after => checked_preserves_first_round
      before after (28#5) true)
    block final accepted

/-- Conditional source-order a6 stage: the three b1 shields established by
    the first-round path suffice for all three checked edits, including
    preservation of earlier a6 targets and the entire state through b5. -/
theorem ready_run_a6 (block : Block) (ready : allA6Shields block) :
    ∃ final, runA6Checked block = some final ∧
      allA6Targets final ∧ secondPrefix final 4 = secondPrefix block 4 := by
  obtain ⟨after28, first⟩ := checked_accepts_shielded block (25#5) true ready.1
  have shield29 : b1Shield after28 (26#5) :=
    checked_preserves_shield block after28 (25#5) true (26#5)
      ready.2.1 first
  have shield31After28 : b1Shield after28 (28#5) :=
    checked_preserves_shield block after28 (25#5) true (28#5)
      ready.2.2 first
  obtain ⟨after29, second⟩ :=
    checked_accepts_shielded after28 (26#5) false shield29
  have shield31 : b1Shield after29 (28#5) :=
    checked_preserves_shield after28 after29 (26#5) false (28#5)
      shield31After28 second
  obtain ⟨final, third⟩ :=
    checked_accepts_shielded after29 (28#5) true shield31
  have target28After28 := checked_meets_target block after28 (25#5) true
    (Or.inl rfl) first
  have target28After29 : a6BitMet after29 (25#5) true := by
    unfold a6BitMet at target28After28 ⊢
    change (secondPrefix after28 5)[1].getLsbD 28 = true at target28After28
    change (secondPrefix after29 5)[1].getLsbD 28 = true
    rw [checked_preserves_lower after28 after29 (26#5) false 25
      (Or.inl ⟨by decide, rfl⟩) second]
    exact target28After28
  have target29After29 := checked_meets_target after28 after29 (26#5) false
    (Or.inr (Or.inl rfl)) second
  have target28 : a6BitMet final (25#5) true := by
    unfold a6BitMet at target28After29 ⊢
    change (secondPrefix after29 5)[1].getLsbD 28 = true at target28After29
    change (secondPrefix final 5)[1].getLsbD 28 = true
    rw [checked_preserves_lower after29 final (28#5) true 25
      (Or.inr ⟨by decide, Or.inl rfl⟩) third]
    exact target28After29
  have target29 : a6BitMet final (26#5) false := by
    unfold a6BitMet at target29After29 ⊢
    change (secondPrefix after29 5)[1].getLsbD 29 = false at target29After29
    change (secondPrefix final 5)[1].getLsbD 29 = false
    rw [checked_preserves_lower after29 final (28#5) true 26
      (Or.inr ⟨by decide, Or.inr rfl⟩) third]
    exact target29After29
  have target31 := checked_meets_target after29 final (28#5) true
    (Or.inr (Or.inr rfl)) third
  have ran : runA6Checked block = some final := by
    exact Cryptopals.MD4B5Ordered55.compose_three_accepts
      (fun current => correctA6Checked current (25#5) true)
      (fun current => correctA6Checked current (26#5) false)
      (fun current => correctA6Checked current (28#5) true)
      block after28 after29 final first second third
  exact ⟨final, ran, ⟨target28, target29, target31⟩,
    (checked_preserves_through_b5 after29 final (28#5) true third).trans
      ((checked_preserves_through_b5 after28 after29 (26#5) false second).trans
        (checked_preserves_through_b5 block after28 (25#5) true first))⟩

end Cryptopals.MD4A6Ordered55
