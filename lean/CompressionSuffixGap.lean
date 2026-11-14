import CompressionTerminalSuffix

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionSuffixGap

open LZSS CompressionPrefixBarrier CompressionPrefixTransport CompressionTerminalSuffix

/-- The raw two-byte advantage follows from actual greedy parsing, without
an assumed score law or an equality to measured output lengths. -/
theorem two_byte_gap (left right : List Byte) (boundary source : Nat)
    (leftBarrier : Barrier left boundary) (rightBarrier : Barrier right boundary)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (room : boundary + 4 ≤ left.length) (small : left.length - boundary ≤ 255)
    (leftSource : positionsBefore left boundary (triple left boundary) = [source])
    (rightSource : positionsBefore right boundary (triple right boundary) = [source])
    (near : boundary - source ≤ 255)
    (full : PrefixMatch left source boundary (left.length - boundary))
    (partialMatch : PrefixMatch right source boundary (right.length - boundary - 1))
    (different : byteAt right (source + (right.length - boundary - 1)) ≠
      byteAt right (boundary + (right.length - boundary - 1))) :
    (compress left).length + 2 = (compress right).length := by
  apply original_byte_count left right boundary 1 leftBarrier rightBarrier sameLength same
  intro fuel leftCache rightCache leftExact rightExact enough
  have leftCount := full_tail_token_count left source boundary fuel leftCache (by omega) small
    leftExact leftSource near full enough
  have rightRoom : boundary + 4 ≤ right.length := by omega
  have rightSmall : right.length - boundary ≤ 255 := by omega
  have rightEnough : right.length - boundary ≤ fuel := by omega
  have rightCount := wrong_tail_token_count right source boundary fuel rightCache rightRoom rightSmall
    rightExact rightSource near partialMatch different rightEnough
  rw [leftCount, rightCount]

theorem padded_monotone (left right : Nat) (ordered : left ≤ right) :
    CompressionOracle.paddedLength left ≤ CompressionOracle.paddedLength right := by
  unfold CompressionOracle.paddedLength
  omega

theorem padded_two_byte_boundary (left right : Nat) (gap : left + 2 = right) (boundary : left % 16 = 14) :
    CompressionOracle.paddedLength right = CompressionOracle.paddedLength left + 16 := by
  unfold CompressionOracle.paddedLength
  omega

theorem sum_pointwise_le {α : Type} (values : List α) (left right : α → Nat)
    (ordered : ∀ value ∈ values, left value ≤ right value) :
    (values.map left).sum ≤ (values.map right).sum := by
  induction values with
  | nil => simp
  | cons first rest ih =>
      have head := ordered first (by simp)
      have tail := ih (fun value member => ordered value (by simp [member]))
      simp only [List.map_cons, List.sum_cons]
      omega

theorem sum_pointwise_strict {α : Type} (values : List α) (left right : α → Nat)
    (ordered : ∀ value ∈ values, left value ≤ right value)
    (strict : ∃ value ∈ values, left value < right value) :
    (values.map left).sum < (values.map right).sum := by
  induction values with
  | nil => simp at strict
  | cons first rest ih =>
      have head := ordered first (by simp)
      obtain ⟨value, member, better⟩ := strict
      rcases List.mem_cons.mp member with same | later
      · subst value
        have tail := sum_pointwise_le rest left right (fun value member => ordered value (by simp [member]))
        simp only [List.map_cons, List.sum_cons]
        omega
      · have tail := ih (fun value member => ordered value (by simp [member])) ⟨value, later, better⟩
        simp only [List.map_cons, List.sum_cons]
        omega

theorem raw_sum_gap {α : Type} (values : List α) (left right : α → Nat)
    (gaps : ∀ value ∈ values, left value + 2 = right value) :
    (values.map left).sum + 2 * values.length = (values.map right).sum := by
  induction values with
  | nil => simp
  | cons first rest ih =>
      have head := gaps first (by simp)
      have tail := ih (fun value member => gaps value (by simp [member]))
      simp only [List.map_cons, List.sum_cons, List.length_cons]
      omega

theorem padded_sum_strict {α : Type} (values : List α) (left right : α → Nat)
    (gaps : ∀ value ∈ values, left value + 2 = right value)
    (crossing : ∃ value ∈ values, left value % 16 = 14) :
    (values.map (fun value => CompressionOracle.paddedLength (left value))).sum <
      (values.map (fun value => CompressionOracle.paddedLength (right value))).sum := by
  apply sum_pointwise_strict
  · intro value member
    exact padded_monotone _ _ (by have := gaps value member; omega)
  · obtain ⟨value, member, boundary⟩ := crossing
    refine ⟨value, member, ?_⟩
    have increase := padded_two_byte_boundary (left value) (right value) (gaps value member) boundary
    omega

end Cryptopals.CompressionSuffixGap
