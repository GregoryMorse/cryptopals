import Timing32FullSchedule

/-! Source-shaped draw cursors for the one-pass 1,025-pair Challenge 32
statistical route. Python and C# traces test the four stop boundaries;
these theorems cover every position, round, slot and candidate/control
branch without replaying the full transcript. -/
namespace Cryptopals.NoisyTimingBudget

def completedRounds (position : Fin 20) (round : Fin 1025) : ℕ :=
  position.val * 1025 + round.val

theorem completed_rounds_lt (position : Fin 20) (round : Fin 1025) :
    completedRounds position round < 20500 := by
  unfold completedRounds
  have hp := position.isLt
  have hr := round.isLt
  omega

def shuffleCursorAfterRound (position : Fin 20) (round : Fin 1025) : ℕ :=
  (completedRounds position round + 1) * 255

def noiseQueryCursorAfterResponse (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (control : Fin 2) : ℕ :=
  pairedQueryOrdinal position round slot control + 1

/-- The entire round shuffle completes before a candidate or control
response can cause an early return. -/
theorem early_stop_shuffle_cursor_le_cap (position : Fin 20)
    (round : Fin 1025) :
    shuffleCursorAfterRound position round ≤ 5227500 := by
  unfold shuffleCursorAfterRound
  have h := completed_rounds_lt position round
  omega

theorem early_stop_noise_cursor_le_cap (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) (control : Fin 2) :
    noiseQueryCursorAfterResponse position round slot control ≤ 10496000 := by
  unfold noiseQueryCursorAfterResponse
  have h := paired_query_ordinal_lt position round slot control
  omega

theorem candidate_control_are_consecutive (position : Fin 20)
    (round : Fin 1025) (slot : Fin 256) :
    noiseQueryCursorAfterResponse position round slot ⟨0, by decide⟩ + 1 =
      noiseQueryCursorAfterResponse position round slot ⟨1, by decide⟩ := by
  simp [noiseQueryCursorAfterResponse, pairedQueryOrdinal]

/-- After rejecting both observations at the last slot, the noise cursor
is exactly the next round's start. -/
theorem full_round_noise_cursor (position : Fin 20) (round : Fin 1025) :
    noiseQueryCursorAfterResponse position round ⟨255, by decide⟩
      ⟨1, by decide⟩ = (completedRounds position round + 1) * 512 := by
  norm_num [noiseQueryCursorAfterResponse, pairedQueryOrdinal, pairOrdinal,
    completedRounds]
  omega

/-- Each measurement asks for jitter before the outlier flag. -/
def sourceNoiseBound (draw : Fin 20992002) : ℕ :=
  if draw.val % 2 = 0 then 8001 else 19

theorem source_noise_jitter_bound (query : Fin 10496001) :
    sourceNoiseBound (noiseDrawVisit ⟨query, ⟨0, by decide⟩⟩) = 8001 := by
  simp [sourceNoiseBound, noiseDrawVisit, noiseDrawOrdinal]

theorem source_noise_outlier_bound (query : Fin 10496001) :
    sourceNoiseBound (noiseDrawVisit ⟨query, ⟨1, by decide⟩⟩) = 19 := by
  simp [sourceNoiseBound, noiseDrawVisit, noiseDrawOrdinal]

/-- The 255 Fisher–Yates calls have bounds 256, 255, ..., 2 in that
order for each of the 20 x 1,025 rounds. -/
def sourceShuffleBound (draw : Fin 5227500) : ℕ :=
  256 - draw.val % 255

theorem source_shuffle_bound_at (position : Fin 20) (round : Fin 1025)
    (step : Fin 255) :
    sourceShuffleBound (shuffleDrawVisit ⟨⟨position, round⟩, step⟩) =
      256 - step.val := by
  simp only [sourceShuffleBound, shuffleDrawVisit, shuffleDrawOrdinal]
  have stepRange := step.isLt
  omega

def sourceWideBound : Fin 20992002 ⊕ Fin 5227500 → ℕ
  | .inl draw => sourceNoiseBound draw
  | .inr draw => sourceShuffleBound draw

theorem source_wide_bound_range (draw : Fin 20992002 ⊕ Fin 5227500) :
    0 < sourceWideBound draw ∧ sourceWideBound draw ≤ 8001 := by
  cases draw with
  | inl noise =>
    simp only [sourceWideBound, sourceNoiseBound]
    split_ifs <;> omega
  | inr shuffle =>
    simp only [sourceWideBound, sourceShuffleBound]
    have rem := Nat.mod_lt shuffle.val (by decide : 0 < 255)
    omega

theorem source_wide_bound_call_count :
    Fintype.card (Fin 20992002 ⊕ Fin 5227500) = 26219502 := by
  simp only [Fintype.card_sum, Fintype.card_fin]

/-- On either early verifier response, both entropy streams consumed only
prefixes of their complete-run budgets. The noise count is in words,
with two bounded draws per timing measurement. -/
theorem early_stop_both_streams_within_cap
    (position : Fin 20) (round : Fin 1025)
    (slot : Fin 256) (control : Fin 2) :
    2 * noiseQueryCursorAfterResponse position round slot control +
      shuffleCursorAfterRound position round ≤ 26219502 := by
  have noise := early_stop_noise_cursor_le_cap position round slot control
  have shuffle := early_stop_shuffle_cursor_le_cap position round
  omega

theorem final_verifier_both_streams_exact :
    2 * 10496001 + 20 * 1025 * 255 = 26219502 := by decide

end Cryptopals.NoisyTimingBudget
