import FiniteRunBounds
import Mathlib.Algebra.Order.BigOperators.Group.Finset

set_option autoImplicit false

/-! An exact size lower bound for representing modular preimages as unions
of ordinary integer intervals. -/
namespace Cryptopals.ModularIntervalFragmentation

open FiniteRunBounds
open scoped BigOperators

def preimage (modulus multiplier : Nat) (target : Finset Nat) : Finset Nat :=
  (Finset.range modulus).filter fun value => (multiplier * value) % modulus ∈ target

private theorem inverse_mul_mod (modulus first second value : Nat)
    (inverse : (first * second) % modulus = 1 % modulus) (within : value < modulus) :
    (first * ((second * value) % modulus)) % modulus = value := by
  rw [Nat.mul_mod_mod, ← Nat.mul_assoc, ← Nat.mod_mul_mod (first * second) value modulus,
    inverse, Nat.mod_mul_mod, Nat.one_mul, Nat.mod_eq_of_lt within]

theorem preimage_eq_inverse_image (modulus multiplier inverse : Nat) (target : Finset Nat)
    (positive : 0 < modulus) (canonical : target ⊆ Finset.range modulus)
    (inverseEq : (multiplier * inverse) % modulus = 1 % modulus) :
    preimage modulus multiplier target = target.image (fun value => (inverse * value) % modulus) := by
  ext value
  constructor
  · intro member
    obtain ⟨inside, selected⟩ := Finset.mem_filter.mp member
    have swapped : (inverse * multiplier) % modulus = 1 % modulus := by
      rwa [Nat.mul_comm inverse multiplier]
    exact Finset.mem_image.mpr ⟨(multiplier * value) % modulus, selected,
      inverse_mul_mod modulus inverse multiplier value swapped (Finset.mem_range.mp inside)⟩
  · intro member
    obtain ⟨result, selected, rfl⟩ := Finset.mem_image.mp member
    refine Finset.mem_filter.mpr ⟨Finset.mem_range.mpr (Nat.mod_lt _ positive), ?_⟩
    rw [inverse_mul_mod modulus multiplier inverse result inverseEq (Finset.mem_range.mp (canonical selected))]
    exact selected

theorem odd_preimage_eq_even_image (half : Nat) (target : Finset Nat) (canonical : target ⊆ Finset.range (half + 1)) :
    preimage (2 * half + 1) (half + 1) target = target.image (fun value => 2 * value) := by
  have inverseEq : ((half + 1) * 2) % (2 * half + 1) = 1 % (2 * half + 1) := by
    rw [show (half + 1) * 2 = 1 + (2 * half + 1) by omega, Nat.add_mod_right]
  have targetFits : target ⊆ Finset.range (2 * half + 1) := by
    intro value member
    have within := Finset.mem_range.mp (canonical member)
    exact Finset.mem_range.mpr (by omega)
  rw [preimage_eq_inverse_image _ _ 2 target (by omega) targetFits inverseEq]
  apply Finset.image_congr
  intro value member
  have within := Finset.mem_range.mp (canonical member)
  exact Nat.mod_eq_of_lt (by omega)

theorem even_image_starts (points : Finset Nat) :
    starts (points.image (fun value => 2 * value)) = points.image (fun value => 2 * value) := by
  ext value
  rw [starts, Finset.mem_filter]
  refine ⟨And.left, fun member => ⟨member, ?_⟩⟩
  by_cases zero : value = 0
  · exact Or.inl zero
  · right
    intro prev
    obtain ⟨first, _, hFirst⟩ := Finset.mem_image.mp member
    obtain ⟨second, _, hSecond⟩ := Finset.mem_image.mp prev
    omega

private theorem even_image_card (points : Finset Nat) :
    (points.image (fun value => 2 * value)).card = points.card := by
  apply Finset.card_image_iff.mpr
  intro first _ second _ equal
  change 2 * first = 2 * second at equal
  omega

/-- The lower bound holds even if the intervals are unordered, overlapping
or allowed to be empty. -/
theorem even_cover_lower (points : Finset Nat) (intervals : Finset (Nat × Nat))
    (exactCover : covered intervals = points.image (fun value => 2 * value)) :
    points.card ≤ intervals.card := by
  have onePoint (interval : Nat × Nat) (member : interval ∈ intervals) :
      (Finset.Icc interval.1 interval.2).card ≤ 1 := by
    rw [Nat.card_Icc]
    by_contra! more
    have evenAt (value : Nat) (inside : value ∈ Finset.Icc interval.1 interval.2) :
        ∃ i, 2 * i = value := by
      have coveredValue : value ∈ covered intervals :=
        Finset.mem_biUnion.mpr ⟨interval, member, inside⟩
      rw [exactCover] at coveredValue
      obtain ⟨i, _, equal⟩ := Finset.mem_image.mp coveredValue
      exact ⟨i, equal⟩
    obtain ⟨first, firstEq⟩ := evenAt interval.1 (Finset.mem_Icc.mpr ⟨le_rfl, by omega⟩)
    obtain ⟨second, secondEq⟩ := evenAt (interval.1 + 1) (Finset.mem_Icc.mpr ⟨by omega, by omega⟩)
    omega
  rw [← even_image_card points, ← exactCover]
  calc
    (covered intervals).card ≤ ∑ interval ∈ intervals, (Finset.Icc interval.1 interval.2).card :=
      Finset.card_biUnion_le
    _ ≤ ∑ _ ∈ intervals, (1 : Nat) := Finset.sum_le_sum onePoint
    _ = _ := by simp

theorem even_cover_attained (points : Finset Nat) :
    ∃ intervals : Finset (Nat × Nat),
      covered intervals = points.image (fun value => 2 * value) ∧ intervals.card = points.card := by
  let singletons := points.image (fun value => (2 * value, 2 * value))
  refine ⟨singletons, ?_, ?_⟩
  · ext value
    constructor
    · intro member
      obtain ⟨interval, inside, location⟩ := Finset.mem_biUnion.mp member
      obtain ⟨source, sourceMem, rfl⟩ := Finset.mem_image.mp inside
      obtain ⟨lower, upper⟩ := Finset.mem_Icc.mp location
      exact Finset.mem_image.mpr ⟨source, sourceMem, Nat.le_antisymm lower upper⟩
    · intro member
      obtain ⟨source, sourceMem, rfl⟩ := Finset.mem_image.mp member
      exact Finset.mem_biUnion.mpr ⟨(2 * source, 2 * source),
        Finset.mem_image.mpr ⟨source, sourceMem, rfl⟩, Finset.mem_Icc.mpr ⟨le_rfl, le_rfl⟩⟩
  · apply Finset.card_image_iff.mpr
    intro first _ second _ equal
    have endpoints := congrArg Prod.fst equal
    change 2 * first = 2 * second at endpoints
    omega

theorem more_runs_in_proper_subset (half : Nat) (many : 1 < half) :
    let domain := Finset.range (2 * half + 1)
    let points := preimage (2 * half + 1) (half + 1) (Finset.range half)
    points ⊂ domain ∧ (starts domain).card = 1 ∧ (starts points).card = half := by
  intro domain points
  have inverseImage : points = (Finset.range half).image (fun value => 2 * value) :=
    odd_preimage_eq_even_image half _ (Finset.range_mono (Nat.le_succ _))
  have startsDomain : starts domain = {0} := by
    ext value
    rw [starts, Finset.mem_filter, Finset.mem_singleton]
    constructor
    · rintro ⟨inside, zero | previous⟩
      · exact zero
      · have within : value < 2 * half + 1 := Finset.mem_range.mp inside
        exact (previous (Finset.mem_range.mpr (by omega))).elim
    · rintro rfl
      exact ⟨Finset.mem_range.mpr (by omega), Or.inl rfl⟩
  refine ⟨?_, ?_, ?_⟩
  · apply Finset.ssubset_iff_subset_ne.mpr
    refine ⟨Finset.filter_subset _ _, ?_⟩
    intro equal
    have inside : 1 ∈ domain := Finset.mem_range.mpr (by omega)
    have member : 1 ∈ points := equal ▸ inside
    rw [inverseImage] at member
    obtain ⟨source, _, impossible⟩ := Finset.mem_image.mp member
    omega
  · rw [startsDomain, Finset.card_singleton]
  · rw [inverseImage, even_image_starts, even_image_card, Finset.card_range]

theorem exponential_interval_count (bits : Nat) :
    let length := (2 : Nat) ^ bits
    let modulus := 2 * length + 1
    let points := preimage modulus (length + 1) (Finset.range length)
    modulus < (2 : Nat) ^ (bits + 2) ∧ (starts points).card = length ∧
      (∀ intervals, covered intervals = points → length ≤ intervals.card) ∧
      (∃ intervals, covered intervals = points ∧ intervals.card = length) := by
  intro length modulus points
  have positive : 0 < length := Nat.pow_pos (by decide)
  have inverseImage : points = (Finset.range length).image (fun value => 2 * value) :=
    odd_preimage_eq_even_image length _ (Finset.range_mono (Nat.le_succ _))
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [Nat.pow_add, show (2 : Nat) ^ 2 = 4 by decide]
    change 2 * length + 1 < length * 4
    omega
  · rw [inverseImage, even_image_starts, even_image_card, Finset.card_range]
  · intro intervals exactCover
    have lower := even_cover_lower (Finset.range length) intervals (exactCover.trans inverseImage)
    simpa only [Finset.card_range] using lower
  · rw [inverseImage]
    simpa only [Finset.card_range] using even_cover_attained (Finset.range length)

end Cryptopals.ModularIntervalFragmentation
