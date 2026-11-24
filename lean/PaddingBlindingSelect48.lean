import PaddingBlindingSource48
import PaddingJointSource48

set_option autoImplicit false
set_option maxRecDepth 2048

namespace Cryptopals.PaddingBlindingSelect48
open Cryptopals.PaddingBlindingSource48
open Cryptopals.PaddingUnitPermutation48

/-- The rational blinding tail is the exact finite-count allocation needed
    by the product-source theorem. -/
theorem blinding_bad_count_129 (message blocks p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (inside : 3 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks)) :
    allBadDrawCount message (4 * blocks) (p * q) (129 * 262144) * 2 ^ 129 ≤
      (p * q) ^ (129 * 262144) := by
  have modulusPositive : 0 < p * q := Nat.mul_pos primeP.pos primeQ.pos
  have denominatorPositive :
      (0 : ℚ) < ((p * q : Nat) : ℚ) ^ (129 * 262144) := by
    exact pow_pos (by exact_mod_cast modulusPositive) _
  have scalePositive : (0 : ℚ) < 2 ^ 129 := by positivity
  have tail := uniform_blinding_exhaustion_129 message blocks p q
    primeP primeQ distinct unitMessage inside byteWidth
  have cross := (div_le_div_iff₀ denominatorPositive scalePositive).mp tail
  have rationalCount :
      (((allBadDrawCount message (4 * blocks) (p * q) (129 * 262144) *
        2 ^ 129 : Nat) : ℚ)) ≤
      (((p * q) ^ (129 * 262144) : Nat) : ℚ) := by
    simpa only [Nat.cast_mul, Nat.cast_pow, Nat.cast_ofNat, one_mul] using cross
  exact_mod_cast rationalCount

/-- All indices whose canonical factor lands in the accepted unit prefix. -/
noncomputable def goodIndices (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus) : Finset (Fin draws) := by
  classical
  exact Finset.univ.filter (fun index =>
    UnitPrefix bound modulus (multiplyResidue message modulus (words index)))

/-- The least successful index, if one exists. -/
noncomputable def firstGoodIndex (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus) : Option (Fin draws) := by
  classical
  let candidates := goodIndices message bound modulus draws words
  exact if h : candidates.Nonempty then some (candidates.min' h) else none

theorem first_good_index_sound (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus) (index : Fin draws)
    (selected : firstGoodIndex message bound modulus draws words = some index) :
    UnitPrefix bound modulus
      (multiplyResidue message modulus (words index)) := by
  classical
  dsimp [firstGoodIndex] at selected
  split_ifs at selected with nonempty
  · have member := Finset.min'_mem _ nonempty
    have equal : (goodIndices message bound modulus draws words).min' nonempty =
        index := Option.some.inj selected
    rw [equal] at member
    exact (Finset.mem_filter.mp member).2

theorem first_good_index_minimal (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus) (index earlier : Fin draws)
    (selected : firstGoodIndex message bound modulus draws words = some index)
    (less : earlier < index) :
    ¬UnitPrefix bound modulus
      (multiplyResidue message modulus (words earlier)) := by
  classical
  intro good
  dsimp [firstGoodIndex] at selected
  split_ifs at selected with nonempty
  · have equal : (goodIndices message bound modulus draws words).min' nonempty =
        index := Option.some.inj selected
    have member : earlier ∈ goodIndices message bound modulus draws words :=
      Finset.mem_filter.mpr ⟨Finset.mem_univ _, good⟩
    have lower := Finset.min'_le _ _ member
    omega

theorem first_good_index_none_iff (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus) :
    firstGoodIndex message bound modulus draws words = none ↔
      ∀ index, ¬UnitPrefix bound modulus
        (multiplyResidue message modulus (words index)) := by
  classical
  constructor
  · intro absent index accepted
    have nonempty : (goodIndices message bound modulus draws words).Nonempty :=
      ⟨index, Finset.mem_filter.mpr ⟨Finset.mem_univ _, accepted⟩⟩
    simp [firstGoodIndex, nonempty] at absent
  · intro rejected
    have empty : ¬(goodIndices message bound modulus draws words).Nonempty := by
      intro ⟨index, member⟩
      exact rejected index (Finset.mem_filter.mp member).2
    simp [firstGoodIndex, empty]

/-- The no-selected-factor event in the actual least-index selector. -/
noncomputable def badBlindingWords (message bound modulus draws : Nat) :
    Finset (Fin draws → Fin modulus) := by
  classical
  exact Finset.univ.filter (fun words =>
    firstGoodIndex message bound modulus draws words = none)

theorem not_bad_blinding_words_iff (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus) :
    words ∉ badBlindingWords message bound modulus draws ↔
      firstGoodIndex message bound modulus draws words ≠ none := by
  simp only [badBlindingWords, Finset.mem_filter, Finset.mem_univ, true_and]

theorem first_good_index_exists_of_not_bad (message bound modulus draws : Nat)
    (words : Fin draws → Fin modulus)
    (good : words ∉ badBlindingWords message bound modulus draws) :
    ∃ index, firstGoodIndex message bound modulus draws words = some index := by
  have present := (not_bad_blinding_words_iff message bound modulus draws words).mp good
  cases selected : firstGoodIndex message bound modulus draws words with
  | none => exact False.elim (present selected)
  | some index => exact ⟨index, rfl⟩

theorem bad_blinding_words_card_eq (message bound modulus draws : Nat) :
    (badBlindingWords message bound modulus draws).card =
      allBadDrawCount message bound modulus draws := by
  classical
  unfold badBlindingWords allBadDrawCount
  simp only [Fintype.card_subtype]
  congr 1
  ext words
  simp only [Finset.mem_filter, Finset.mem_univ, true_and]
  exact first_good_index_none_iff message bound modulus draws words

theorem selected_blinding_bad_count_129 (message blocks p q : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (inside : 3 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks)) :
    (badBlindingWords message (4 * blocks) (p * q) (129 * 262144)).card *
        2 ^ 129 ≤ (p * q) ^ (129 * 262144) := by
  rw [bad_blinding_words_card_eq]
  exact blinding_bad_count_129 message blocks p q primeP primeQ distinct
    unitMessage inside byteWidth

end Cryptopals.PaddingBlindingSelect48
