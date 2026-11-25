import Fault66CanonicalRoot

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.FaultOracle

/-- Any square root determines a returned minimal-sign representative. -/
theorem canonical_root_of_any_square
    (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p)
    (square : root * root = value) :
    ∃ chosen, canonicalSquareRoot p value = some chosen ∧
      chosen * chosen = value ∧ chosen.val ≤ (-chosen).val ∧
      (chosen = root ∨ chosen = -root) := by
  by_cases smaller : root.val ≤ (-root).val
  · exact ⟨root, canonical_square_root_of_solution p value root square smaller,
      square, smaller, Or.inl rfl⟩
  · have negSquare : (-root) * (-root) = value := by
      simpa only [mul_neg, neg_mul, neg_neg] using square
    have negSmaller : (-root).val ≤ (-(-root)).val := by
      simpa only [neg_neg] using Nat.le_of_lt (Nat.lt_of_not_ge smaller)
    exact ⟨-root, canonical_square_root_of_solution p value (-root)
      negSquare negSmaller, negSquare, negSmaller, Or.inr rfl⟩

/-- The specification returns no root exactly for nonsquares. -/
theorem canonical_root_none_iff
    (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) :
    canonicalSquareRoot p value = none ↔
      ¬∃ root : ZMod p, root * root = value := by
  constructor
  · intro absent ⟨root, square⟩
    obtain ⟨chosen, found, _, _, _⟩ :=
      canonical_root_of_any_square p value root square
    rw [absent] at found
    cases found
  · intro nonsquare
    cases found : canonicalSquareRoot p value with
    | none => rfl
    | some root =>
      exact False.elim (nonsquare ⟨root,
        canonical_square_root_sound p value root found⟩)

/-- Every returned root is the smaller of its two signed representatives. -/
theorem canonical_root_minimal
    (p : Nat) [Fact (Nat.Prime p)] (value root : ZMod p)
    (found : canonicalSquareRoot p value = some root) :
    root.val ≤ (-root).val := by
  have square := canonical_square_root_sound p value root found
  obtain ⟨chosen, selected, _, minimal, _⟩ :=
    canonical_root_of_any_square p value root square
  rw [found] at selected
  have equal : root = chosen := Option.some.inj selected
  simpa only [equal] using minimal

/-- Any returned root has one of the two signs of any supplied square root. -/
theorem canonical_root_found_sign
    (p : Nat) [Fact (Nat.Prime p)] (value sourceRoot returned : ZMod p)
    (sourceSquare : sourceRoot * sourceRoot = value)
    (found : canonicalSquareRoot p value = some returned) :
    returned = sourceRoot ∨ returned = -sourceRoot := by
  obtain ⟨chosen, selected, _, _, signed⟩ :=
    canonical_root_of_any_square p value sourceRoot sourceSquare
  rw [found] at selected
  have equal : returned = chosen := Option.some.inj selected
  exact equal ▸ signed

/-- A canonical square root is unique, including the self-opposite case. -/
theorem canonical_root_unique
    (p : Nat) [Fact (Nat.Prime p)] (value left right : ZMod p)
    (leftSquare : left * left = value)
    (rightSquare : right * right = value)
    (leftMinimal : left.val ≤ (-left).val)
    (rightMinimal : right.val ≤ (-right).val) :
    left = right := by
  have l := canonical_square_root_of_solution p value left leftSquare leftMinimal
  have r := canonical_square_root_of_solution p value right rightSquare rightMinimal
  rw [l] at r
  exact Option.some.inj r

/-- Zero has a canonical root even when it is self-opposite. -/
theorem canonical_root_zero (p : Nat) [Fact (Nat.Prime p)] :
    canonicalSquareRoot p 0 = some 0 := by
  apply canonical_square_root_of_solution p 0 0
  · simp
  · simp

end Cryptopals.FaultOracle
