import PaddingLinearRunFamily47

set_option autoImplicit false

namespace Cryptopals.PaddingLinearReachabilityBoundary47

open PaddingIntervals PaddingOracleHistory
open PaddingLinearSelectorFamily47

/-- Below the width edge, every hit of the true message lies on the
    arithmetic progression used by the long-run witness. -/
theorem small_true_hit_progression (b multiplier : Int)
    (positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (small : multiplier < b)
    (accepted : honestOracle b multiplier = true) :
    ∃ j : Int, 0 ≤ j ∧ multiplier = 1 + 128 * j := by
  let j := (multiplier - 1) / 128
  let residue := (multiplier - 1) % 128
  have residueNonnegative : 0 ≤ residue := by
    dsimp [residue]
    exact Int.emod_nonneg _ (by decide)
  have residueSmall : residue < 128 := by
    dsimp [residue]
    exact Int.emod_lt_of_pos _ (by decide)
  have decomposition : multiplier - 1 = 128 * j + residue := by
    dsimp [j, residue]
    have equality := Int.mul_ediv_add_emod (multiplier - 1) 128
    omega
  have jNonnegative : 0 ≤ j := by
    dsimp [j]
    exact Int.ediv_nonneg (by omega) (by decide)
  by_cases zero : residue = 0
  · exact ⟨j, jNonnegative, by omega⟩
  · have lower : 2 + 128 * j ≤ multiplier := by omega
    have upper : multiplier ≤ 128 + 128 * j := by omega
    have rejected := rejects_between b j multiplier positiveB jNonnegative
      lower upper small
    rw [accepted] at rejected
    contradiction

theorem small_true_hit_accepts_anchor (b multiplier : Int)
    (positiveB : 0 < b) (positiveMultiplier : 0 < multiplier)
    (small : multiplier < b)
    (accepted : honestOracle b multiplier = true) :
    PrefixAccepted ((2 * b) * multiplier) (256 * b) b := by
  obtain ⟨j, nonnegativeJ, equation⟩ :=
    small_true_hit_progression b multiplier positiveB positiveMultiplier small accepted
  have product : (2 * b) * multiplier = (2 * b) + (256 * b) * j := by
    rw [equation]
    ring
  have rem : ((2 * b) * multiplier) % (256 * b) = 2 * b := by
    rw [product, Int.add_mul_emod_self_left]
    exact Int.emod_eq_of_lt (by omega) (by omega)
  unfold PrefixAccepted
  rw [rem]
  constructor <;> omega

/-- Any exact interval state reached using only such small true hits still
    represents the anchor 2b. In particular it cannot be the supplied
    two-point lower-bound state, which omits that anchor. -/
theorem small_history_retains_anchor (b : Int) (intervals : List Interval)
    (history : List Int) (positiveB : 0 < b)
    (represents : Represents intervals history (256 * b) b)
    (smallHits : ∀ multiplier ∈ history,
      0 < multiplier ∧ multiplier < b ∧ honestOracle b multiplier = true) :
    ContainsAny intervals (2 * b) := by
  have original : PrefixAccepted (2 * b) (256 * b) b := by
    unfold PrefixAccepted
    rw [Int.emod_eq_of_lt (by omega) (by omega)]
    constructor <;> omega
  have matchedHistory : Matches history (2 * b) (256 * b) b := by
    intro multiplier member
    have properties := smallHits multiplier member
    exact small_true_hit_accepts_anchor b multiplier positiveB
      properties.1 properties.2.1 properties.2.2
  exact (represents (2 * b) (by omega)).mpr ⟨original, matchedHistory⟩

theorem lower_bound_pair_not_small_history (b previous : Int)
    (positiveB : 0 < b) :
    ¬ ∃ history : List Int,
      Represents (PaddingLinearSelectorFamily47.pairState b previous).intervals
        history (256 * b) b ∧
      (∀ multiplier ∈ history,
        0 < multiplier ∧ multiplier < b ∧ honestOracle b multiplier = true) := by
  rintro ⟨history, represents, smallHits⟩
  have retained := small_history_retains_anchor b _ history positiveB
    represents smallHits
  simp [PaddingLinearSelectorFamily47.pairState, ContainsAny, Contains] at retained

end Cryptopals.PaddingLinearReachabilityBoundary47
