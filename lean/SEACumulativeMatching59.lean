import SEACollectionCapacity59
import SEARefinementCapacity59
import CurveCounterEntryDomains

set_option autoImplicit false
set_option Elab.async false

/-! Complete matching-counter capacity for the original generated SEA
    controller. Only the diagnostic counter is projected here. The work
    and retained-state bounds have separate, wider cost semantics. -/
namespace Cryptopals.SEACumulativeMatching59

open SEAObservationStepContext SEAControllerGeneratedEntry
open SEAControllerCompletionProgram (refinement)
open SEAControllerCollectionEntry (run root)
open SEAControllerPointEntry (points)
open SchoofOddSelectorPublic (curveCutoff)
open CurveCounterEntryDomains

variable {p : Nat} [Fact (Nat.Prime p)]

/-- Project the same branches as the completion program. The refinement
    report already includes the collection counter, so it is read once. -/
noncomputable def cumulative (config : Configuration p) (limit : Nat) : Nat :=
  let first := run config limit (selected config)
  match first.result with
  | .error _ | .ok (some _) => first.matchingWork
  | .ok none =>
      let second := refinement config limit (selected config)
      match second.result with
      | .error _ | .ok (some _) => second.matchingWork
      | .ok none =>
          if config.verifyObservations then
            second.matchingWork + (SEAControllerExactTail.resolved config true
              (root config).value limit (points config limit) second.state).counter
          else second.matchingWork

attribute [local irreducible] run refinement selected points

theorem refinement_bound (config : Configuration p) (limit : Nat)
    (room : config.csharp = true → 4 * curveCutoff p ≤ 2147483647)
    (fits : limit ≤ 2147483647)
    (reached : (run config limit (selected config)).result = .ok none) :
    (refinement config limit (selected config)).matchingWork ≤
      64 * ((points config limit).length * limit) := by
  have domain := SEAControllerCompletionMeaning.input_domain config limit (selected config)
    (ready_wide config room).1 reached
  have first := SEACollectionCapacity59.collection_capacity config limit room fits
  have second := SEARefinementCapacity59.start_capacity config (root config).value limit
    (points config limit) (selected config) (run config limit (selected config)).state
    (run config limit (selected config)).matchingWork 0 fits domain
  unfold refinement
  dsimp only
  omega

theorem cumulative_bound (config : Configuration p) (limit : Nat)
    (room : config.csharp = true → 4 * curveCutoff p ≤ 2147483647)
    (fits : limit ≤ 2147483647) :
    cumulative config limit ≤ 64 * ((points config limit).length * limit) := by
  have first := SEACollectionCapacity59.collection_capacity config limit room fits
  unfold cumulative
  dsimp only
  split
  · omega
  · omega
  · rename_i reached
    have second := refinement_bound config limit room fits reached
    split
    · exact second
    · exact second
    · split
      · rename_i checked
        rw [SEAControllerEnvelopeCounters.final_verified_counter config _ _ _ _ checked,
          Nat.add_zero]
        exact second
      · exact second

theorem verified_zero (config : Configuration p) (limit : Nat)
    (room : config.csharp = true → 4 * curveCutoff p ≤ 2147483647)
    (fits : limit ≤ 2147483647) (checked : config.verifyObservations = true) :
    cumulative config limit = 0 := by
  have empty : (points config limit).length = 0 := by
    rw [SEAControllerPointEntry.point_count]
    simp only [SEAPointPreparationEntry.compute, SEAPointScanProgram.source_points,
      checked, or_true, ite_true, List.length_nil]
  have cap := cumulative_bound config limit room fits
  simpa only [empty, Nat.zero_mul, Nat.mul_zero, Nat.le_zero] using cap

/-- The 64-bit bound holds for every supported nonnegative supplied
    budget and the default squared width. Both host branches satisfy it
    on the shared width domain. No successful selection is assumed. -/
theorem generated_int64 (config : Configuration p) (raw : Option Int)
    (supported : Supported true p raw) :
    cumulative config (SEAControllerOriginalEntry.limit (p := p) raw) ≤
      9223372036854775807 := by
  let limit := SEAControllerOriginalEntry.limit (p := p) raw
  have widths := supported rfl
  have fits : limit ≤ 2147483647 := by
    have supplied := matching_value_fits p raw widths.2.1 widths.2.2
    unfold limit SEAControllerOriginalEntry.limit
    omega
  have room : config.csharp = true → 4 * curveCutoff p ≤ 2147483647 :=
    fun _ => (selector_and_root_fit p widths.1).1
  have count := (SEAControllerPointEntry.count_bound config limit).trans
    ((min_le_right p p.size).trans widths.1)
  exact (cumulative_bound config limit room fits).trans
    ((Nat.mul_le_mul_left 64 (Nat.mul_le_mul count fits)).trans (by decide))

/-- A prefix of nonnegative increments fits whenever the cumulative
    counter fits. This also covers additions within a single call. -/
theorem intermediate_int64 (config : Configuration p) (raw : Option Int)
    (supported : Supported true p raw) (current rest : Nat)
    (split : cumulative config (SEAControllerOriginalEntry.limit (p := p) raw) =
      current + rest) : current ≤ 9223372036854775807 := by
  have cap := generated_int64 config raw supported
  omega

end Cryptopals.SEACumulativeMatching59
