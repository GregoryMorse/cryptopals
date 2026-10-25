import IntegerCurveCoordinates

set_option autoImplicit false

/-! The source's canonical root and its normalized negative enumerate every
canonical integer root. Coincident zero entries are retained, as in the
two-element source traversal. All results concern arithmetic only. -/
namespace Cryptopals.CanonicalRootSigns

open Cryptopals.AffineCanonicalCoordinates

def negative (p answer : Nat) : Nat := normalize p (-(answer : Int))

variable (p : Nat) [Fact (Nat.Prime p)]

def roots (value : ZMod p) : List Nat :=
  match CanonicalRootSource.root p value with
  | none => []
  | some answer => [answer, negative p answer]

theorem negative_field (answer : Nat) : (negative p answer : ZMod p) = -(answer : ZMod p) := by
  simp only [negative, IntegerCurveCoordinates.normalize_field, Int.cast_neg, Int.cast_natCast]

theorem negative_bounded (answer : Nat) : negative p answer < p := normalize_bounded p _

theorem canonical_equal (left right : Nat) (hl : left < p) (hr : right < p)
    (same : (left : ZMod p) = (right : ZMod p)) : left = right := by
  have values := congrArg ZMod.val same
  simpa only [ZMod.val_natCast, Nat.mod_eq_of_lt hl, Nat.mod_eq_of_lt hr] using values

omit [Fact (Nat.Prime p)] in
theorem negative_zero : negative p 0 = 0 := by
  simp only [negative, Int.natCast_zero, neg_zero, AffineCanonicalCoordinates.normalize,
    Int.zero_emod, Int.toNat_zero]

theorem negative_involution (answer : Nat) (within : answer < p) : negative p (negative p answer) = answer := by
  apply canonical_equal p _ _ (negative_bounded p _) within
  rw [negative_field, negative_field, neg_neg]

theorem roots_none_iff (large : 2 < p) (value : ZMod p) : roots p value = [] ↔ ¬IsSquare value := by
  cases found : CanonicalRootSource.root p value with
  | none => simpa only [roots, found, true_iff] using (CanonicalRootSource.root_none_iff p large value).1 found
  | some answer =>
      have square : IsSquare value := ⟨(answer : ZMod p), by
        simpa only [pow_two] using (CanonicalRootSource.root_sound p large value answer found).1.symm⟩
      simp only [roots, found, List.cons_ne_nil, false_iff, not_not]
      exact square

theorem roots_mem_iff (large : 2 < p) (value : ZMod p) (answer : Nat) (within : answer < p) :
    answer ∈ roots p value ↔ (answer : ZMod p) ^ 2 = value := by
  cases found : CanonicalRootSource.root p value with
  | none =>
      have nonsquare := (CanonicalRootSource.root_none_iff p large value).1 found
      simp only [roots, found, List.not_mem_nil, false_iff]
      intro square
      exact nonsquare ⟨(answer : ZMod p), by simpa only [pow_two] using square.symm⟩
  | some first =>
      obtain ⟨square, firstWithin, _⟩ := CanonicalRootSource.root_sound p large value first found
      simp only [roots, found, List.mem_cons, List.not_mem_nil, or_false]
      constructor
      · rintro (rfl | rfl)
        · exact square
        · rw [negative_field, neg_sq, square]
      · intro equation
        rcases (sq_eq_sq_iff_eq_or_eq_neg).1 (equation.trans square.symm) with positive | opposite
        · exact Or.inl (canonical_equal p answer first within firstWithin positive)
        · apply Or.inr
          apply canonical_equal p answer (negative p first) within (negative_bounded p first)
          rw [negative_field]
          exact opposite

theorem roots_canonical (large : 2 < p) (value : ZMod p) (answer : Nat) (member : answer ∈ roots p value) :
    answer < p := by
  cases found : CanonicalRootSource.root p value with
  | none => simp only [roots, found, List.not_mem_nil] at member
  | some first =>
      have firstWithin := (CanonicalRootSource.root_sound p large value first found).2.1
      simp only [roots, found, List.mem_cons, List.not_mem_nil, or_false] at member
      rcases member with rfl | rfl
      · exact firstWithin
      · exact negative_bounded p _

theorem roots_complete (large : 2 < p) (value answer : ZMod p) (square : answer ^ 2 = value) :
    answer.val ∈ roots p value := by
  apply (roots_mem_iff p large value answer.val (ZMod.val_lt _)).2
  simpa only [ZMod.natCast_zmod_val] using square

theorem roots_length (large : 2 < p) (value : ZMod p) :
    (roots p value).length = if IsSquare value then 2 else 0 := by
  classical
  cases found : CanonicalRootSource.root p value with
  | none =>
      have nonsquare := (CanonicalRootSource.root_none_iff p large value).1 found
      simp only [roots, found, List.length_nil, ite_eq_right nonsquare]
  | some first =>
      have square : IsSquare value := ⟨(first : ZMod p), by
        simpa only [pow_two] using (CanonicalRootSource.root_sound p large value first found).1.symm⟩
      simp only [roots, found, List.length_cons, List.length_nil, ite_eq_left square]

theorem roots_zero (large : 2 < p) : roots p 0 = [0, 0] := by
  have found := CanonicalRootSource.root_of_canonical_solution p large 0 0 (by simp) (by simp)
  simp only [roots, found, ZMod.val_zero, negative_zero]

theorem negative_equal_iff (large : 2 < p) (answer : Nat) (within : answer < p) :
    negative p answer = answer ↔ answer = 0 := by
  have twoNonzero : (2 : ZMod p) ≠ 0 := by
    intro zero
    have castZero : ((2 : Nat) : ZMod p) = 0 := by simpa using zero
    have values := congrArg ZMod.val castZero
    rw [ZMod.val_natCast, Nat.mod_eq_of_lt large, ZMod.val_zero] at values
    contradiction
  constructor
  · intro same
    have fields := congrArg (fun value : Nat => (value : ZMod p)) same
    rw [negative_field] at fields
    have twice : (2 : ZMod p) * (answer : ZMod p) = 0 := by linear_combination -fields
    have zero := (mul_eq_zero.1 twice).resolve_left twoNonzero
    exact canonical_equal p answer 0 within (Fact.out : Nat.Prime p).pos (by simpa using zero)
  · rintro rfl
    exact negative_zero p

theorem roots_nodup_iff (large : 2 < p) (value : ZMod p) : (roots p value).Nodup ↔ value ≠ 0 := by
  cases found : CanonicalRootSource.root p value with
  | none =>
      have nonsquare := (CanonicalRootSource.root_none_iff p large value).1 found
      have nonzero : value ≠ 0 := by rintro rfl; exact nonsquare IsSquare.zero
      simp only [roots, found, List.nodup_nil, true_iff]
      exact nonzero
  | some first =>
      obtain ⟨square, within, _⟩ := CanonicalRootSource.root_sound p large value first found
      have same := negative_equal_iff p large first within
      have rootZero : first = 0 ↔ value = 0 := by
        constructor
        · rintro rfl; simpa using square.symm
        · intro zero
          have fieldZero : (first : ZMod p) = 0 := by simpa only [zero, pow_eq_zero_iff (by decide : 2 ≠ 0)] using square
          exact canonical_equal p first 0 within (Fact.out : Nat.Prime p).pos (by simpa using fieldZero)
      simp only [roots, found, List.nodup_cons, List.mem_cons, List.not_mem_nil, or_false,
        List.nodup_nil, not_false_eq_true, and_self, and_true]
      rw [eq_comm, same, rootZero]

end Cryptopals.CanonicalRootSigns
