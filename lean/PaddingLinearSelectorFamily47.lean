import PaddingLinearPlateauFamily47
import PaddingSourceController
import Mathlib.Tactic.Linarith

set_option autoImplicit false

namespace Cryptopals.PaddingLinearSelectorFamily47

open PaddingIntervals PaddingLinearPlateauFamily47
open PaddingOracleSourceTrace PaddingSourceController PaddingSourceScan

def honestOracle (b multiplier : Int) : Bool :=
  decide (2 * b ≤ ((2 * b + 1) * multiplier) % (256 * b)) &&
    decide (((2 * b + 1) * multiplier) % (256 * b) < 3 * b)

def pairState (b previous : Int) : State :=
  ⟨[(2 * b + 1, 2 * b + 1), (2 * b + 3, 2 * b + 3)], some previous, 0, 2⟩

/-- Between two displayed hits the honest message accepts no multiplier,
    provided the whole window lies below the byte-width edge. -/
theorem rejects_between (b j multiplier : Int)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (lower : 2 + 128 * j ≤ multiplier)
    (upper : multiplier ≤ 128 + 128 * j)
    (beforeEdge : multiplier < b) :
    honestOracle b multiplier = false := by
  let remainder := multiplier - 128 * j
  have remainderBounds : 2 ≤ remainder ∧ remainder ≤ 128 := by
    dsimp [remainder]
    omega
  by_cases final : remainder = 128
  · have multiplierForm : multiplier = 128 * (j + 1) := by
      dsimp [remainder] at final
      omega
    have product : (2 * b + 1) * multiplier =
        multiplier + (256 * b) * (j + 1) := by
      rw [multiplierForm]
      ring
    have modulo : ((2 * b + 1) * multiplier) % (256 * b) = multiplier := by
      rw [product, Int.add_mul_emod_self_left]
      exact Int.emod_eq_of_lt (by omega) (by omega)
    have rejected : ¬ PrefixAccepted ((2 * b + 1) * multiplier) (256 * b) b := by
      unfold PrefixAccepted
      rw [modulo]
      omega
    simpa [honestOracle, PrefixAccepted, Bool.and_eq_true] using rejected
  · have less : remainder ≤ 127 := by omega
    have lowerProduct : (2 * b) * 2 ≤ (2 * b) * remainder := by
      nlinarith
    have upperProduct : (2 * b) * remainder ≤ (2 * b) * 127 := by
      nlinarith
    have residueBounds :
        0 ≤ (2 * b) * remainder + multiplier ∧
          (2 * b) * remainder + multiplier < 256 * b := by
      constructor <;> omega
    have product : (2 * b + 1) * multiplier =
        ((2 * b) * remainder + multiplier) + (256 * b) * j := by
      dsimp [remainder]
      ring
    have modulo : ((2 * b + 1) * multiplier) % (256 * b) =
        (2 * b) * remainder + multiplier := by
      rw [product, Int.add_mul_emod_self_left]
      exact Int.emod_eq_of_lt residueBounds.1 residueBounds.2
    have rejected : ¬ PrefixAccepted ((2 * b + 1) * multiplier) (256 * b) b := by
      unfold PrefixAccepted
      rw [modulo]
      omega
    simpa [honestOracle, PrefixAccepted, Bool.and_eq_true] using rejected

theorem scan_next_hit (b j : Int)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * (j + 1) < b) :
    (scan (honestOracle b) (2 + 128 * j) (1 + 128 * (j + 1)) 128).answer =
      some (1 + 128 * (j + 1)) ∧
    (scan (honestOracle b) (2 + 128 * j) (1 + 128 * (j + 1)) 128).calls = 128 := by
  let first := 2 + 128 * j
  let hit := 1 + 128 * (j + 1)
  have accepted : honestOracle b hit = true := by
    simpa [honestOracle, PrefixAccepted, Bool.and_eq_true] using
      (separated_candidates_share_hits b (j + 1)
        positiveB (by omega) beforeEdge).1
  have rejected : ∀ multiplier, first ≤ multiplier → multiplier < hit →
      honestOracle b multiplier = false := by
    intro multiplier low high
    exact rejects_between b j multiplier positiveB nonnegativeJ
      (by dsimp [first] at low; omega) (by dsimp [hit] at high; omega)
      (by dsimp [hit] at high; omega)
  cases answer : (scan (honestOracle b) first hit 128).answer with
  | none =>
      have detail := absent_properties (honestOracle b) first hit 128 answer
      have count : (scan (honestOracle b) first hit 128).calls = 128 := by
        have length : (hit - first + 1).toNat = 128 := by
          dsimp [hit, first]
          omega
        rw [detail.1, length]
        rfl
      have denied := detail.2 hit (by dsimp [hit, first]; omega)
        (by rw [count]; dsimp [hit, first]; omega)
      rw [accepted] at denied
      contradiction
  | some value =>
      have detail := found_properties (honestOracle b) first hit value 128 answer
      have same : value = hit := by
        by_contra different
        have falseAt := rejected value detail.1 (by omega)
        have trueAt := detail.2.2.1
        rw [falseAt] at trueAt
        cases trueAt
      subst value
      constructor
      · simp only [hit]
      · have count := detail.2.2.2.1
        dsimp [hit, first] at count
        omega

theorem selector_next_hit (b j : Int)
    (positiveB : 0 < b) (nonnegativeJ : 0 ≤ j)
    (beforeEdge : 3 + 384 * (j + 1) < b) :
    (choose (honestOracle b) (256 * b) b
      (pairState b (1 + 128 * j)) 128).answer =
        some (1 + 128 * (j + 1)) ∧
    (choose (honestOracle b) (256 * b) b
      (pairState b (1 + 128 * j)) 128).calls = 128 := by
  have firstEq : 1 + 128 * j + 1 = 2 + 128 * j := by omega
  have lastEq : 2 + 128 * j + 128 - 1 = 1 + 128 * (j + 1) := by omega
  simpa [choose, pairState, linear, firstEq, lastEq] using
    scan_next_hit b j positiveB nonnegativeJ beforeEdge

end Cryptopals.PaddingLinearSelectorFamily47
