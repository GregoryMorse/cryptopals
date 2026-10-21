import MD4NaitoSourceA6Shield55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceShield55

theorem d6_signed_preserves_free_shields (block : Block)
    (shield : Cryptopals.MD4D6Ordered55.b2Shield block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate
      block) := by
  have same (step : Nat) (bounds : 6 ≤ step ∧ step < 16) :
      Cryptopals.MD4Path55.stepWord
        (Cryptopals.MD4D6Correction55.naitoSignedD6Candidate block)
          step = Cryptopals.MD4Path55.stepWord block step :=
    Cryptopals.MD4PathBridge55.d6_signed_preserves_other_first_round_step
      block shield step (Or.inr bounds)
  exact free_shields_of_same_output_words block _
    (same 9 (by decide)) (same 10 (by decide))
    (same 12 (by decide)) (same 13 (by decide)) shields

theorem d6_checked_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4D6Ordered55.correctD6Checked block =
      some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4D6Ordered55.correctD6Checked at accepted
  split_ifs at accepted with met shield
  · cases accepted
    exact shields
  · cases accepted
    exact d6_signed_preserves_free_shields block shield shields

theorem source_through_d6_has_free_shields (initial : Block) :
    ∃ beforeB5 beforeA6 beforeD6 beforeC6 : Block,
      Cryptopals.MD4C6ShieldSource55.c5Stages
        (Cryptopals.MD4C6ShieldSource55.beforeC5Source initial)
        beforeB5 ∧
      Cryptopals.MD4B5Ordered55.runB5Checked beforeB5 = some beforeA6 ∧
      Cryptopals.MD4A6Ordered55.runA6Checked beforeA6 = some beforeD6 ∧
      Cryptopals.MD4D6Ordered55.correctD6Checked beforeD6 =
        some beforeC6 ∧
      freeShields beforeC6 := by
  obtain ⟨beforeB5, beforeA6, beforeD6, beforeC6,
    ranB5, ranA6, ranD6, _, _, _, _, stages⟩ :=
    Cryptopals.MD4C6ShieldSource55.source_through_d6_c6_low_shields initial
  have c5Shields : freeShields beforeB5 :=
    c5_stages_preserve_free_shields _ beforeB5 stages
      (source_before_c5_has_free_shields initial)
  have b5Shields : freeShields beforeA6 :=
    b5_checked_run_preserves_free_shields beforeB5 beforeA6 ranB5 c5Shields
  have a6Shields : freeShields beforeD6 :=
    a6_checked_run_preserves_free_shields beforeA6 beforeD6 ranA6 b5Shields
  exact ⟨beforeB5, beforeA6, beforeD6, beforeC6,
    stages, ranB5, ranA6, ranD6,
    d6_checked_preserves_free_shields beforeD6 beforeC6 ranD6 a6Shields⟩

end Cryptopals.MD4NaitoSourceShield55
