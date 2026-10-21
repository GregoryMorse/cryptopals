import RC4ReferenceHostDecision

/-! Executable exact-integer fixed-reference winner. The first byte wins
    ties, matching Python's `max` and the C# strict-`>` scan. -/
namespace Cryptopals.RC4ReferenceHostSelector

abbrev Byte := Fin 256
abbrev Histogram := Byte → Nat

def score (counts referenceCount : Histogram) (candidate : Byte) : Int :=
  RC4ReferenceIntegerModel.hostScore counts referenceCount candidate

def choose (counts referenceCount : Histogram)
    (current next : Byte) : Byte :=
  if score counts referenceCount current <
      score counts referenceCount next then next else current

def winner (counts referenceCount : Histogram) : Byte :=
  (List.finRange 256).foldl (choose counts referenceCount) 0

theorem choose_current_le (counts referenceCount : Histogram)
    (current next : Byte) :
    score counts referenceCount current ≤
      score counts referenceCount (choose counts referenceCount current next) := by
  simp only [choose]
  split_ifs with h <;> omega

theorem choose_next_le (counts referenceCount : Histogram)
    (current next : Byte) :
    score counts referenceCount next ≤
      score counts referenceCount (choose counts referenceCount current next) := by
  simp only [choose]
  split_ifs with h <;> omega

theorem choose_tie_keeps_first (counts referenceCount : Histogram)
    (current next : Byte)
    (equal : score counts referenceCount current =
      score counts referenceCount next) :
    choose counts referenceCount current next = current := by
  simp [choose, equal]

private theorem fold_current_le (counts referenceCount : Histogram)
    (values : List Byte) (current : Byte) :
    score counts referenceCount current ≤
      score counts referenceCount
        (values.foldl (choose counts referenceCount) current) := by
  induction values generalizing current with
  | nil => simp
  | cons next rest ih =>
      simpa only [List.foldl_cons] using
        (choose_current_le counts referenceCount current next).trans
          (ih (choose counts referenceCount current next))

private theorem fold_member_le (counts referenceCount : Histogram)
    (values : List Byte) (current value : Byte)
    (member : value ∈ values) :
    score counts referenceCount value ≤
      score counts referenceCount
        (values.foldl (choose counts referenceCount) current) := by
  induction values generalizing current with
  | nil => simp at member
  | cons next rest ih =>
      simp only [List.mem_cons] at member
      rcases member with rfl | hrest
      · simpa only [List.foldl_cons] using
          (choose_next_le counts referenceCount current value).trans
            (fold_current_le counts referenceCount rest
              (choose counts referenceCount current value))
      · simpa only [List.foldl_cons] using
          ih (choose counts referenceCount current next) hrest

theorem winner_max (counts referenceCount : Histogram) (candidate : Byte) :
    score counts referenceCount candidate ≤
      score counts referenceCount (winner counts referenceCount) := by
  have member : candidate ∈ List.finRange 256 := by simp
  exact fold_member_le counts referenceCount
    (List.finRange 256) 0 candidate member

end Cryptopals.RC4ReferenceHostSelector
