import Mathlib.Order.Interval.Finset.Nat
import Mathlib.Data.Finset.Card

set_option autoImplicit false

/-! Cardinality and representation bounds for runs of consecutive natural
numbers inside a finite range. -/
namespace Cryptopals.FiniteRunBounds

def starts (points : Finset Nat) : Finset Nat :=
  points.filter fun point => point = 0 ∨ point - 1 ∉ points

theorem starts_le (points : Finset Nat) (size : Nat) (fits : points ⊆ Finset.range size) :
    (starts points).card ≤ min points.card (size - points.card + 1) := by
  refine le_min (Finset.card_filter_le _ _) ?_
  have injects : ((starts points).erase 0).card ≤ (Finset.range size \ points).card := by
    apply Finset.card_le_card_of_injOn (fun point => point - 1)
    · intro point member
      obtain ⟨nonzero, start⟩ := Finset.mem_erase.mp member
      obtain ⟨inside, start⟩ := Finset.mem_filter.mp start
      have bounded := Finset.mem_range.mp (fits inside)
      change point - 1 ∈ Finset.range size \ points
      exact Finset.mem_sdiff.mpr ⟨Finset.mem_range.mpr (by omega), start.resolve_left nonzero⟩
    · intro a ha b hb equal
      have aNonzero := (Finset.mem_erase.mp ha).1
      have bNonzero := (Finset.mem_erase.mp hb).1
      change a - 1 = b - 1 at equal
      omega
  rw [Finset.card_sdiff_of_subset fits, Finset.card_range] at injects
  have erased := Finset.pred_card_le_card_erase (s := starts points) (a := 0)
  change (starts points).card ≤ size - points.card + 1
  omega

def covered (intervals : Finset (Nat × Nat)) : Finset Nat :=
  intervals.biUnion fun interval => Finset.Icc interval.1 interval.2

def Separated (intervals : Finset (Nat × Nat)) : Prop :=
  ∀ a ∈ intervals, ∀ b ∈ intervals, a ≠ b → a.2 + 1 < b.1 ∨ b.2 + 1 < a.1

theorem starts_covered (intervals : Finset (Nat × Nat))
    (ordered : ∀ a ∈ intervals, a.1 ≤ a.2) (separated : Separated intervals) :
    starts (covered intervals) = intervals.image Prod.fst := by
  ext point
  constructor
  · intro member
    obtain ⟨inside, first⟩ := Finset.mem_filter.mp member
    obtain ⟨a, aMem, pointMem⟩ := Finset.mem_biUnion.mp inside
    obtain ⟨lower, upper⟩ := Finset.mem_Icc.mp pointMem
    suffices a.1 = point from Finset.mem_image.mpr ⟨a, aMem, this⟩
    by_contra different
    have prevMem : point - 1 ∈ covered intervals := by
      exact Finset.mem_biUnion.mpr ⟨a, aMem, Finset.mem_Icc.mpr ⟨by omega, by omega⟩⟩
    exact (first.resolve_left (by omega)) prevMem
  · intro member
    obtain ⟨a, aMem, rfl⟩ := Finset.mem_image.mp member
    refine Finset.mem_filter.mpr ⟨Finset.mem_biUnion.mpr
      ⟨a, aMem, Finset.mem_Icc.mpr ⟨Nat.le_refl _, ordered a aMem⟩⟩, ?_⟩
    by_cases zero : a.1 = 0
    · exact Or.inl zero
    · right
      intro prev
      obtain ⟨b, bMem, prevMem⟩ := Finset.mem_biUnion.mp prev
      obtain ⟨lower, upper⟩ := Finset.mem_Icc.mp prevMem
      by_cases same : a = b
      · subst b
        omega
      · have aOrdered := ordered a aMem
        rcases separated a aMem b bMem same with gap | gap <;> omega

theorem starts_covered_card (intervals : Finset (Nat × Nat))
    (ordered : ∀ a ∈ intervals, a.1 ≤ a.2) (separated : Separated intervals) :
    (starts (covered intervals)).card = intervals.card := by
  rw [starts_covered intervals ordered separated]
  apply Finset.card_image_iff.mpr
  intro a aMem b bMem same
  by_contra different
  have aOrdered := ordered a aMem
  have bOrdered := ordered b bMem
  rcases separated a aMem b bMem different with gap | gap <;> omega

theorem interval_count_le (intervals : Finset (Nat × Nat)) (size : Nat)
    (ordered : ∀ a ∈ intervals, a.1 ≤ a.2) (separated : Separated intervals)
    (fits : ∀ a ∈ intervals, a.2 < size) :
    intervals.card ≤ min (covered intervals).card (size - (covered intervals).card + 1) := by
  rw [← starts_covered_card intervals ordered separated]
  apply starts_le
  intro point member
  obtain ⟨a, aMem, inside⟩ := Finset.mem_biUnion.mp member
  exact Finset.mem_range.mpr ((Finset.mem_Icc.mp inside).2.trans_lt (fits a aMem))

theorem starts_bound_attained (size count : Nat) (fits : count ≤ size) :
    ∃ points : Finset Nat, points ⊆ Finset.range size ∧ points.card = count ∧
      (starts points).card = min count (size - count + 1) := by
  let runs := min count (size - count + 1)
  have runsLeCount : runs ≤ count := min_le_left _ _
  have runsLeGaps : runs ≤ size - count + 1 := min_le_right _ _
  let place (index : Nat) := index + min index (runs - 1)
  have increasing : StrictMono place := by
    intro i j earlier
    have monotoneMin : min i (runs - 1) ≤ min j (runs - 1) := min_le_min earlier.le (Nat.le_refl _)
    unfold place
    omega
  let points := (Finset.range count).image place
  have pointFits : points ⊆ Finset.range size := by
    intro point member
    obtain ⟨i, earlier, rfl⟩ := Finset.mem_image.mp member
    have within := Finset.mem_range.mp earlier
    have shift := min_le_right i (runs - 1)
    apply Finset.mem_range.mpr
    dsimp [place]
    omega
  have startFor (i : Nat) (within : i < count) : place i ∈ starts points ↔ i < runs := by
    have member : place i ∈ points := Finset.mem_image.mpr ⟨i, Finset.mem_range.mpr within, rfl⟩
    have positive : 0 < runs := by
      change 0 < min count (size - count + 1)
      exact lt_min (by omega) (Nat.zero_lt_succ _)
    rw [starts, Finset.mem_filter, and_iff_right member]
    by_cases before : i < runs
    · refine iff_of_true ?_ before
      by_cases first : i = 0
      · left
        simp [first, place]
      · right
        intro prev
        obtain ⟨j, _, same⟩ := Finset.mem_image.mp prev
        have iValue : place i = i + i := by simp [place, min_eq_left (by omega : i ≤ runs - 1)]
        have jBefore : j < i := by
          by_contra! later
          have ordered := increasing.monotone later
          omega
        have jValue : place j = j + j := by simp [place, min_eq_left (by omega : j ≤ runs - 1)]
        omega
    · refine iff_of_false ?_ before
      rintro (zero | missing)
      · dsimp [place] at zero
        omega
      · apply missing
        have previousValue : place (i - 1) = place i - 1 := by
          simp only [place, min_eq_right (by omega : runs - 1 ≤ i - 1),
            min_eq_right (by omega : runs - 1 ≤ i)]
          omega
        exact Finset.mem_image.mpr ⟨i - 1, Finset.mem_range.mpr (by omega), previousValue⟩
  have startsImage : starts points = (Finset.range runs).image place := by
    ext point
    constructor
    · intro first
      obtain ⟨i, bounded, rfl⟩ := Finset.mem_image.mp (Finset.mem_filter.mp first).1
      exact Finset.mem_image.mpr ⟨i, Finset.mem_range.mpr
        ((startFor i (Finset.mem_range.mp bounded)).mp first), rfl⟩
    · intro member
      obtain ⟨i, bounded, rfl⟩ := Finset.mem_image.mp member
      have inside := Finset.mem_range.mp bounded
      exact (startFor i (inside.trans_le runsLeCount)).mpr inside
  refine ⟨points, pointFits, ?_, ?_⟩
  · simp only [points, Finset.card_image_of_injective _ increasing.injective, Finset.card_range]
  · rw [startsImage, Finset.card_image_of_injective _ increasing.injective, Finset.card_range]

theorem strict_descent_bound {α : Type*} (stage : Nat → Finset α) (length : Nat)
    (shrinks : ∀ i < length, stage (i + 1) ⊂ stage i) :
    (stage length).card + length ≤ (stage 0).card := by
  induction length with
  | zero => simp
  | succ length ih =>
    have prior := ih (fun i before => shrinks i (before.trans (Nat.lt_succ_self _)))
    have drop := Finset.card_lt_card (shrinks length (Nat.lt_succ_self _))
    omega

end Cryptopals.FiniteRunBounds
