import MD4NaitoSourceB5Shield55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceShield55

theorem a6_signed_preserves_free_shields (block : Block) (bit : BitVec 5)
    (shield : Cryptopals.MD4A6Ordered55.b1Shield block bit)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate
      block bit) := by
  have same (step : Nat) (bounds : 6 ≤ step ∧ step < 16) :
      Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4A6Correction55.naitoSignedA6Candidate block bit)
          step = Cryptopals.MD4Path55.stepWord block step :=
    Cryptopals.MD4PathBridge55.a6_signed_preserves_later_first_round_step
      block bit shield step bounds
  exact free_shields_of_same_output_words block _
    (same 9 (by decide)) (same 10 (by decide))
    (same 12 (by decide)) (same 13 (by decide)) shields

theorem a6_checked_preserves_free_shields (block final : Block)
    (bit : BitVec 5) (wanted : Bool)
    (accepted : Cryptopals.MD4A6Ordered55.correctA6Checked
      block bit wanted = some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4A6Ordered55.correctA6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact shields
  · cases accepted
    exact a6_signed_preserves_free_shields block bit shield shields

theorem a6_checked_run_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4A6Ordered55.runA6Checked block = some final)
    (shields : freeShields block) : freeShields final := by
  have trans : ∀ x y z : Block,
      (freeShields y → freeShields x) →
      (freeShields z → freeShields y) →
      (freeShields z → freeShields x) := by
    intro x y z xy yz hz
    exact xy (yz hz)
  have first : ∀ x y : Block,
      Cryptopals.MD4A6Ordered55.correctA6Checked x (25#5) true = some y →
      (freeShields x → freeShields y) := by
    intro x y accepted h
    exact a6_checked_preserves_free_shields x y (25#5) true accepted h
  have second : ∀ x y : Block,
      Cryptopals.MD4A6Ordered55.correctA6Checked x (26#5) false = some y →
      (freeShields x → freeShields y) := by
    intro x y accepted h
    exact a6_checked_preserves_free_shields x y (26#5) false accepted h
  have third : ∀ x y : Block,
      Cryptopals.MD4A6Ordered55.correctA6Checked x (28#5) true = some y →
      (freeShields x → freeShields y) := by
    intro x y accepted h
    exact a6_checked_preserves_free_shields x y (28#5) true accepted h
  have keeps := Cryptopals.MD4B5Ordered55.compose_three_preserves
    (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
      current (25#5) true)
    (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
      current (26#5) false)
    (fun current => Cryptopals.MD4A6Ordered55.correctA6Checked
      current (28#5) true)
    (fun after before => freeShields before → freeShields after)
    trans first second third block final accepted
  exact keeps shields

theorem source_through_a6_has_free_shields (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)
        beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      freeShields beforeD6 := by
  obtain ⟨beforeB5, beforeA6, beforeD6, _,
    ranB5, ranA6, _, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  have c5Shields : freeShields beforeB5 :=
    c5_stages_preserve_free_shields _ beforeB5 stages
      (source_before_c5_has_free_shields initial)
  exact ⟨beforeB5, beforeA6, beforeD6, stages, ranB5, ranA6,
    a6_checked_run_preserves_free_shields beforeA6 beforeD6 ranA6
      (b5_checked_run_preserves_free_shields beforeB5 beforeA6 ranB5
        c5Shields)⟩

end Cryptopals.MD4NaitoSourceShield55
