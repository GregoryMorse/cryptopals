import Mathlib.GroupTheory.OrderOfElement
import Mathlib.Order.MinMax

/-! A finite, first-match x-only subgroup scan. The tag-separation premise is
    explicit: an actual HMAC collision bound is a separate cryptographic claim. -/
namespace Cryptopals.TwistUnsignedOracle

variable {G Tag : Type*} [AddCommGroup G] [DecidableEq Tag]

def scanUnsigned (base : G) (order : Nat) (tag : G → Tag)
    (secret : Nat) : Option Nat :=
  (List.range (order / 2 + 1)).find? (fun guess =>
    decide (tag (guess • base) = tag (secret • base)))

def unsignedResidue (order secret : Nat) : Nat :=
  min (secret % order) (order - secret % order)

theorem opposite_residue (base : G) (order secret : Nat)
    (positive : 0 < order) (baseOrder : addOrderOf base = order) :
    (order - secret % order) • base = -(secret • base) := by
  have within : secret % order ≤ order := Nat.le_of_lt (Nat.mod_lt secret positive)
  have period : order • base = 0 := by
    rw [← baseOrder]
    exact addOrderOf_nsmul_eq_zero base
  have sum : (order - secret % order) • base +
      (secret % order) • base = 0 := by
    rw [← add_nsmul, Nat.sub_add_cancel within]
    exact period
  have reduced : (secret % order) • base = secret • base := by
    simpa [baseOrder] using mod_addOrderOf_nsmul base secret
  rw [reduced] at sum
  exact eq_neg_iff_add_eq_zero.mpr sum

theorem unsigned_within_half (order secret : Nat) (positive : 0 < order) :
    unsignedResidue order secret < order / 2 + 1 := by
  unfold unsignedResidue
  have residueWithin : secret % order < order := Nat.mod_lt secret positive
  omega

omit [DecidableEq Tag] in
theorem unsigned_tag_matches (base : G) (order secret : Nat)
    (tag : G → Tag) (positive : 0 < order)
    (baseOrder : addOrderOf base = order)
    (tagNeg : ∀ point, tag (-point) = tag point) :
    tag (unsignedResidue order secret • base) =
      tag (secret • base) := by
  have reduced : (secret % order) • base = secret • base := by
    simpa [baseOrder] using mod_addOrderOf_nsmul base secret
  have opposite := opposite_residue base order secret positive baseOrder
  unfold unsignedResidue
  rcases min_choice (secret % order) (order - secret % order) with choice | choice
  · rw [choice, reduced]
  · rw [choice, opposite, tagNeg]

/-- The exhaustive scan returns the unique unsigned residue if tags of the
    tested points distinguish the two possible signed residues. This is a
    conditional oracle theorem, independent of any HMAC distribution claim. -/
theorem scan_recovers_unsigned (base : G) (order secret : Nat)
    (tag : G → Tag) (positive : 0 < order)
    (baseOrder : addOrderOf base = order)
    (tagNeg : ∀ point, tag (-point) = tag point)
    (noSpurious : ∀ guess, guess < order / 2 + 1 →
      tag (guess • base) = tag (secret • base) →
        guess = secret % order ∨ guess = order - secret % order) :
    scanUnsigned base order tag secret =
      some (unsignedResidue order secret) := by
  have within := unsigned_within_half order secret positive
  have matching := unsigned_tag_matches base order secret tag
    positive baseOrder tagNeg
  apply List.find?_range_eq_some.mpr
  refine ⟨by simpa [scanUnsigned] using matching,
    List.mem_range.mpr within, ?_⟩
  intro guess earlier
  by_contra accepted
  have matchTag : tag (guess • base) = tag (secret • base) := by
    simpa using accepted
  have options := noSpurious guess (lt_trans earlier within) matchTag
  unfold unsignedResidue at earlier
  rcases options with same | opposite
  · have lower : min (secret % order) (order - secret % order) ≤ guess := by
      rw [same]
      exact min_le_left _ _
    omega
  · have lower : min (secret % order) (order - secret % order) ≤ guess := by
      rw [opposite]
      exact min_le_right _ _
    omega

omit [DecidableEq Tag] in
theorem tag_match_has_signed_residue (base : G) (order secret guess : Nat)
    (tag : G → Tag) (positive : 0 < order)
    (baseOrder : addOrderOf base = order)
    (guessWithin : guess < order)
    (separates : ∀ a b, a < order → b < order →
      tag (a • base) = tag (b • base) →
        a • base = b • base ∨ a • base = -(b • base))
    (matching : tag (guess • base) = tag (secret • base)) :
    guess = secret % order ∨ guess = order - secret % order := by
  have residueWithin : secret % order < order := Nat.mod_lt secret positive
  have reduced : (secret % order) • base = secret • base := by
    simpa [baseOrder] using mod_addOrderOf_nsmul base secret
  have injective : Set.InjOn (fun n : Nat => n • base) (Set.Iio order) := by
    simpa [baseOrder] using (nsmul_injOn_Iio_addOrderOf (x := base))
  rcases separates guess (secret % order) guessWithin residueWithin
    (by rw [reduced]; exact matching) with same | opposite
  · exact Or.inl (injective guessWithin residueWithin same)
  · by_cases residueZero : secret % order = 0
    · have guessZero : guess = 0 := injective guessWithin
        positive (by simpa [residueZero] using opposite)
      exact Or.inl (by simpa [residueZero] using guessZero)
    · have complementWithin : order - secret % order < order := by omega
      have complement : (order - secret % order) • base =
          -(secret • base) := opposite_residue base order secret
            positive baseOrder
      have sameComplement : guess • base =
          (order - secret % order) • base := by
        rw [complement, ← reduced]
        exact opposite
      exact Or.inr (injective guessWithin complementWithin sameComplement)

/-- A geometric tag-separation premise says equal tags identify equal or
    opposite subgroup points. That condition is enough for the finite scan;
    no hypothesis about how the attacker schedules the first match remains. -/
theorem scan_recovers_unsigned_of_point_separation (base : G)
    (order secret : Nat) (tag : G → Tag)
    (positive : 0 < order) (baseOrder : addOrderOf base = order)
    (tagNeg : ∀ point, tag (-point) = tag point)
    (separates : ∀ a b, a < order → b < order →
      tag (a • base) = tag (b • base) →
        a • base = b • base ∨ a • base = -(b • base)) :
    scanUnsigned base order tag secret =
      some (unsignedResidue order secret) := by
  apply scan_recovers_unsigned base order secret tag positive baseOrder tagNeg
  intro guess guessWithin matching
  have within : guess < order := by omega
  exact tag_match_has_signed_residue base order secret guess tag
    positive baseOrder within separates matching

end Cryptopals.TwistUnsignedOracle
