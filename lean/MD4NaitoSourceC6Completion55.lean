import MD4NaitoSourceC6Shield55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceShield55

private theorem bind_preserves {α : Type} (first second : α → Option α)
    (invariant : α → Prop)
    (firstKeeps : ∀ x y, first x = some y → invariant x → invariant y)
    (secondKeeps : ∀ x y, second x = some y → invariant x → invariant y)
    (initial final : α)
    (accepted : (first initial).bind second = some final)
    (ready : invariant initial) : invariant final := by
  cases firstResult : first initial with
  | none => simp [firstResult] at accepted
  | some middle =>
    have secondResult : second middle = some final := by
      simpa [firstResult] using accepted
    exact secondKeeps middle final secondResult
      (firstKeeps initial middle firstResult ready)

theorem c6_low_run_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4C6Ordered55.runC6LowChecked block =
      some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C6Ordered55.runC6LowChecked at accepted
  change (Cryptopals.MD4C6Ordered55.correctC6Checked block (28#5) true).bind
      (fun middle => Cryptopals.MD4C6Ordered55.correctC6Checked middle
        (29#5) false) = some final at accepted
  have first : ∀ x y : Block,
      Cryptopals.MD4C6Ordered55.correctC6Checked x (28#5) true = some y →
      freeShields x → freeShields y := by
    intro x y accepted h
    exact c6_low_checked_preserves_free_shields x y (28#5) true
      (Or.inl rfl) accepted h
  have second : ∀ x y : Block,
      Cryptopals.MD4C6Ordered55.correctC6Checked x (29#5) false = some y →
      freeShields x → freeShields y := by
    intro x y accepted h
    exact c6_low_checked_preserves_free_shields x y (29#5) false
      (Or.inr rfl) accepted h
  exact bind_preserves
    (fun x => Cryptopals.MD4C6Ordered55.correctC6Checked x (28#5) true)
    (fun x => Cryptopals.MD4C6Ordered55.correctC6Checked x (29#5) false)
    freeShields first second block final accepted shields

theorem c6_high_preserves_free_shields (block : Block)
    (ready : Cryptopals.MD4C6HighOrdered55.highReady block)
    (shields : freeShields block) :
    freeShields (Cryptopals.MD4C6Bit32Correction55.specialCorrection
      block) := by
  let candidate := Cryptopals.MD4C6Bit32Correction55.specialCorrection block
  have rejoined := Cryptopals.MD4PathBridge55.c6_high_rejoins_prefix11
    block ready
  have middle (step : Nat) (bounds : 7 ≤ step ∧ step ≤ 10) :
      Cryptopals.MD4Path55.stepWord candidate step =
        Cryptopals.MD4Path55.stepWord block step :=
    Cryptopals.MD4PathBridge55.rejoined_prefix11_preserves_steps7_to10
      block candidate rejoined step bounds
  have later (step : Nat) (bounds : 11 ≤ step ∧ step < 16) :
      Cryptopals.MD4Path55.stepWord candidate step =
        Cryptopals.MD4Path55.stepWord block step := by
    have words : ∀ index : Fin 16, 11 ≤ index.val →
        candidate[index.val] = block[index.val] := by
      intro index bound
      exact Cryptopals.MD4C6Bit32Correction55.special_correction_preserves_other_word
        block index (by omega) (by omega) (by omega)
    have eq := Cryptopals.MD4StateShift55.first_round_rejoin_continues_from
      Cryptopals.MD4.initial candidate block 11 (step + 1 - 11)
        (by omega) rejoined words
    have idx : 11 + (step + 1 - 11) = step + 1 := by omega
    rw [idx] at eq
    rw [Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
      bounds.2,
      Cryptopals.MD4PathBridge55.path_step_is_first_round _ step
        bounds.2, eq]
  exact free_shields_of_same_output_words block candidate
    (middle 9 (by decide)) (middle 10 (by decide))
    (later 12 (by decide)) (later 13 (by decide)) shields

theorem c6_high_checked_preserves_free_shields (block final : Block)
    (accepted : Cryptopals.MD4C6HighOrdered55.correctHighChecked block =
      some final)
    (shields : freeShields block) : freeShields final := by
  unfold Cryptopals.MD4C6HighOrdered55.correctHighChecked at accepted
  split_ifs at accepted with met ready
  · cases accepted
    exact shields
  · cases accepted
    exact c6_high_preserves_free_shields block ready shields

end Cryptopals.MD4NaitoSourceShield55
