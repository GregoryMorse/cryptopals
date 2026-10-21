import Std

set_option autoImplicit false

namespace Cryptopals.DSAAlgebra

/-- Equality of integer residues avoids assuming an unverified field instance. -/
def Congruent (left right modulus : Int) : Prop := left % modulus = right % modulus

theorem congruent_add (a b c d q : Int) (left : Congruent a b q) (right : Congruent c d q) :
    Congruent (a + c) (b + d) q := by
  unfold Congruent at *
  simp only [Int.add_emod, Int.emod_emod, left, right]

theorem congruent_sub (a b c d q : Int) (left : Congruent a b q) (right : Congruent c d q) :
    Congruent (a - c) (b - d) q := by
  unfold Congruent at *
  simp only [Int.sub_emod, Int.emod_emod, left, right]

theorem congruent_mul (a b c d q : Int) (left : Congruent a b q) (right : Congruent c d q) :
    Congruent (a * c) (b * d) q := by
  unfold Congruent at *
  simp only [Int.mul_emod, Int.emod_emod, left, right]

theorem canonical_unique (left right q : Int) (_positive : 0 < q)
    (leftRange : 0 ≤ left ∧ left < q) (rightRange : 0 ≤ right ∧ right < q)
    (same : Congruent left right q) : left = right := by
  unfold Congruent at same
  rwa [Int.emod_eq_of_lt leftRange.1 leftRange.2, Int.emod_eq_of_lt rightRange.1 rightRange.2] at same

theorem inverse_cancels (value multiplier inverse q : Int)
    (unit : Congruent (multiplier * inverse) 1 q) :
    Congruent ((value * multiplier) * inverse) value q := by
  have result := congruent_mul value value (multiplier * inverse) 1 q rfl unit
  simpa [Int.mul_assoc, Int.mul_one] using result

theorem signing_equation (hash privateKey r nonce inverse q : Int)
    (unit : Congruent (inverse * nonce) 1 q) :
    Congruent ((inverse * (hash + privateKey * r)) * nonce) (hash + privateKey * r) q := by
  have result := congruent_mul (hash + privateKey * r) (hash + privateKey * r) (inverse * nonce) 1 q rfl unit
  simpa [Int.mul_assoc, Int.mul_comm, Int.mul_left_comm] using result

end Cryptopals.DSAAlgebra
