import MD4ModificationCore

set_option autoImplicit false

namespace Cryptopals.MD4TargetBits55

abbrev Word := BitVec 32

def bit (index : Nat) : Word := (1 : Word) <<< index

/-- Replace only the selected bits with the corresponding reference bits. -/
def align (raw reference selected : Word) : Word :=
  raw ^^^ ((raw &&& selected) ^^^ (reference &&& selected))

theorem clear_mask (raw selected : Word) :
    (raw &&& ~~~selected) &&& selected = 0 := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_not]
  cases raw.getLsbD index <;>
    cases selected.getLsbD index <;> simp [within]

theorem align_mask (raw reference selected : Word) :
    align raw reference selected &&& selected = reference &&& selected := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  simp only [align, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases raw.getLsbD index <;>
    cases reference.getLsbD index <;>
    cases selected.getLsbD index <;> decide

theorem align_disjoint (raw reference selected shield : Word)
    (disjoint : selected &&& shield = 0) :
    align raw reference selected &&& shield = raw &&& shield := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hz := congrArg (fun word : Word => word.getLsbD index) disjoint
  simp only [BitVec.getLsbD_and] at hz
  simp only [align, BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases hr : raw.getLsbD index <;>
    cases hf : reference.getLsbD index <;>
    cases hs : selected.getLsbD index <;>
    cases hp : shield.getLsbD index <;> simp_all

theorem clear_disjoint (raw selected shield : Word)
    (disjoint : selected &&& shield = 0) :
    (raw &&& ~~~selected) &&& shield = raw &&& shield := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hz := congrArg (fun word : Word => word.getLsbD index) disjoint
  simp only [BitVec.getLsbD_and] at hz
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_not]
  cases hr : raw.getLsbD index <;>
    cases hs : selected.getLsbD index <;>
    cases hp : shield.getLsbD index <;> simp_all

theorem set_disjoint (raw selected shield : Word)
    (disjoint : selected &&& shield = 0) :
    (raw ||| selected) &&& shield = raw &&& shield := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index within
  have hz := congrArg (fun word : Word => word.getLsbD index) disjoint
  simp only [BitVec.getLsbD_and] at hz
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or]
  cases hr : raw.getLsbD index <;>
    cases hs : selected.getLsbD index <;>
    cases hp : shield.getLsbD index <;> simp_all

/-- Equality on a combined selector mask implies equality on each included
    single-bit mask. -/
theorem masked_eq_of_included (left right mask selected : Word)
    (included : mask &&& selected = selected)
    (equal : left &&& mask = right &&& mask) :
    left &&& selected = right &&& selected := by
  calc
    left &&& selected = left &&& (mask &&& selected) := by rw [included]
    _ = (left &&& mask) &&& selected := by rw [BitVec.and_assoc]
    _ = (right &&& mask) &&& selected := by rw [equal]
    _ = right &&& selected := by rw [BitVec.and_assoc, included]

end Cryptopals.MD4TargetBits55
