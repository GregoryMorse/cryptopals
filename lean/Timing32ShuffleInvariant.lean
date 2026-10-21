import Timing32FixtureEntropy
import Solution4_32
import Init.Data.Array.Perm

/-! A source-shaped invariant for the Challenge 32 Fisher–Yates loop. -/
namespace Cryptopals.NoisyTiming

open Cryptopals.FixedXor Cryptopals.SingleByteXor

theorem timing_shuffle_step_is_swap (order : Array Nat) (draw word : Nat)
    (hsize : order.size = 256) (hdraw : draw < 255) :
    (timingShuffleStep (order, draw) word).1 =
      order.swap (255 - draw) (word % (255 - draw + 1))
        (by omega) (by
          have positive : 0 < 255 - draw + 1 := by omega
          have remainder := Nat.mod_lt word positive
          omega) := by
  have hi : 255 - draw < order.size := by omega
  have hj : word % (255 - draw + 1) < order.size := by
    have positive : 0 < 255 - draw + 1 := by omega
    have remainder := Nat.mod_lt word positive
    omega
  simp [timingShuffleStep, Array.swap, Array.set!_eq_setIfInBounds,
    Array.setIfInBounds_def, hi, hj]

theorem timing_shuffle_step_perm (order : Array Nat) (draw word : Nat)
    (hsize : order.size = 256) (hdraw : draw < 255) :
    (timingShuffleStep (order, draw) word).1.Perm order := by
  rw [timing_shuffle_step_is_swap order draw word hsize hdraw]
  exact Array.swap_perm (by omega) (by
    have positive : 0 < 255 - draw + 1 := by omega
    have remainder := Nat.mod_lt word positive
    omega)

theorem timing_shuffle_step_size_draw (order : Array Nat) (draw word : Nat)
    (hsize : order.size = 256) (hdraw : draw < 255) :
    (timingShuffleStep (order, draw) word).1.size = 256 ∧
      (timingShuffleStep (order, draw) word).2 = draw + 1 := by
  constructor
  · rw [timing_shuffle_step_is_swap order draw word hsize hdraw]
    simpa using hsize
  · rfl

theorem timing_shuffle_advance_invariant (order : Array Nat) (draw : Nat)
    (words : List Nat) (hsize : order.size = 256)
    (hbudget : draw + words.length ≤ 255) :
    (timingShuffleAdvance (order, draw) words).1.Perm order ∧
      (timingShuffleAdvance (order, draw) words).1.size = 256 ∧
      (timingShuffleAdvance (order, draw) words).2 = draw + words.length := by
  induction words generalizing order draw with
  | nil =>
      simp [timingShuffleAdvance, hsize]
  | cons word rest ih =>
      have hdraw : draw < 255 := by simp at hbudget; omega
      let next := timingShuffleStep (order, draw) word
      have hstepPerm : next.1.Perm order :=
        timing_shuffle_step_perm order draw word hsize hdraw
      have hstep := timing_shuffle_step_size_draw order draw word hsize hdraw
      have hnextBudget : next.2 + rest.length ≤ 255 := by
        rw [hstep.2]
        simp only [List.length_cons] at hbudget
        omega
      have hrest := ih next.1 next.2 hstep.1 hnextBudget
      change (timingShuffleAdvance next rest).1.Perm order ∧
        (timingShuffleAdvance next rest).1.size = 256 ∧
        (timingShuffleAdvance next rest).2 = draw + (word :: rest).length
      refine ⟨hrest.1.trans hstepPerm, hrest.2.1, ?_⟩
      rw [hrest.2.2, hstep.2]
      simp only [List.length_cons]
      omega

theorem timing_shuffle_order_perm (words : List Nat)
    (hwords : words.length = 255) :
    (timingShuffleOrder words).Perm ((List.range 256).toArray) := by
  have invariant := timing_shuffle_advance_invariant
    ((List.range 256).toArray) 0 words (by simp) (by omega)
  exact invariant.1

theorem timing_shuffle_order_candidate_once (words : List Nat)
    (hwords : words.length = 255) (candidate : Nat)
    (hcandidate : candidate < 256) :
    (timingShuffleOrder words).toList.count candidate = 1 := by
  have perm := (timing_shuffle_order_perm words hwords).toList
  rw [perm.count candidate]
  simp [hcandidate]

theorem byte_keys_from_range :
    (List.range 256).map (BitVec.ofNat 8) = keys := by
  apply List.ext_getElem
  · simp only [keys, List.length_map, List.length_range, List.length_ofFn]
  · intro i hi hj
    simp only [keys, List.getElem_map, List.getElem_range, List.getElem_ofFn]
    simp only [BitVec.ofFin_eq_ofNat]

theorem timing_shuffle_byte_order_perm (words : List Nat)
    (hwords : words.length = 255) :
    ((timingShuffleOrder words).toList.map (BitVec.ofNat 8)).Perm keys := by
  have permutation := (timing_shuffle_order_perm words hwords).toList
  have mapped := permutation.map (BitVec.ofNat 8)
  simpa only [List.toList_toArray, byte_keys_from_range] using mapped

theorem timing_shuffle_byte_candidate_once (words : List Nat)
    (hwords : words.length = 255) (candidate : Byte) :
    ((timingShuffleOrder words).toList.map (BitVec.ofNat 8)).count candidate = 1 :=
  (shuffled_round_complete _ (timing_shuffle_byte_order_perm words hwords) candidate).2

theorem timing_shuffle_rounds_candidate_count (roundWords : List (List Nat))
    (hwords : ∀ words ∈ roundWords, words.length = 255)
    (candidate : Nat) (hcandidate : candidate < 256) :
    ((roundWords.map fun words => (timingShuffleOrder words).toList).flatten).count
      candidate = roundWords.length := by
  induction roundWords with
  | nil => simp
  | cons words rest ih =>
      have hfirst := hwords words (by simp)
      have hrest : ∀ item ∈ rest, item.length = 255 := by
        intro item inside
        exact hwords item (by simp [inside])
      have tail := ih hrest
      simp only [List.map_cons, List.flatten_cons, List.count_append,
        List.length_cons]
      rw [timing_shuffle_order_candidate_once words hfirst candidate hcandidate,
        tail]
      omega

theorem timing_shuffle_byte_rounds_candidate_count (roundWords : List (List Nat))
    (hwords : ∀ words ∈ roundWords, words.length = 255)
    (candidate : Byte) :
    ((roundWords.map fun words =>
      (timingShuffleOrder words).toList.map (BitVec.ofNat 8)).flatten).count
      candidate = roundWords.length := by
  induction roundWords with
  | nil => simp
  | cons words rest ih =>
      have hfirst := hwords words (by simp)
      have hrest : ∀ item ∈ rest, item.length = 255 := by
        intro item inside
        exact hwords item (by simp [inside])
      have tail := ih hrest
      simp only [List.map_cons, List.flatten_cons, List.count_append,
        List.length_cons]
      rw [timing_shuffle_byte_candidate_once words hfirst candidate, tail]
      omega

/-- The source's `scores[candidate].append(value)` on each rejected paired
    visit, represented by the length of that candidate's score list. -/
def appendScoreCounts (counts : Byte → Nat) (order : List Byte) : Byte → Nat :=
  order.foldl (fun table byte => Function.update table byte (table byte + 1)) counts

theorem append_score_counts_correct (counts : Byte → Nat) (order : List Byte)
    (candidate : Byte) :
    appendScoreCounts counts order candidate =
      counts candidate + order.count candidate := by
  induction order generalizing counts with
  | nil => simp [appendScoreCounts]
  | cons byte rest ih =>
      simp only [appendScoreCounts, List.foldl_cons]
      change appendScoreCounts (Function.update counts byte (counts byte + 1))
        rest candidate = _
      rw [ih]
      by_cases equal : byte = candidate
      · subst byte
        simp
        omega
      · rw [Function.update_of_ne (Ne.symm equal)]
        simp [equal]

def scoreCountsAfterRounds (counts : Byte → Nat)
    (roundWords : List (List Nat)) : Byte → Nat :=
  roundWords.foldl (fun table words =>
    appendScoreCounts table
      ((timingShuffleOrder words).toList.map (BitVec.ofNat 8))) counts

theorem score_counts_after_rounds_correct (counts : Byte → Nat)
    (roundWords : List (List Nat))
    (hwords : ∀ words ∈ roundWords, words.length = 255)
    (candidate : Byte) :
    scoreCountsAfterRounds counts roundWords candidate =
      counts candidate + roundWords.length := by
  induction roundWords generalizing counts with
  | nil => simp [scoreCountsAfterRounds]
  | cons words rest ih =>
      have hfirst := hwords words (by simp)
      have hrest : ∀ item ∈ rest, item.length = 255 := by
        intro item inside
        exact hwords item (by simp [inside])
      simp only [scoreCountsAfterRounds, List.foldl_cons]
      change scoreCountsAfterRounds
        (appendScoreCounts counts
          ((timingShuffleOrder words).toList.map (BitVec.ofNat 8)))
        rest candidate = _
      rw [ih _ hrest, append_score_counts_correct,
        timing_shuffle_byte_candidate_once words hfirst candidate]
      simp only [List.length_cons]
      omega

theorem statistical_route_scores_per_candidate (roundWords : List (List Nat))
    (hrounds : roundWords.length = 1025)
    (hwords : ∀ words ∈ roundWords, words.length = 255)
    (candidate : Byte) :
    scoreCountsAfterRounds (fun _ => 0) roundWords candidate = 1025 := by
  rw [score_counts_after_rounds_correct (fun _ => 0) roundWords hwords candidate,
    hrounds]

end Cryptopals.NoisyTiming
