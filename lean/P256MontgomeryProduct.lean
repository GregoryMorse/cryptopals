import P256MontgomeryFinish
import WordSchoolbookProduct

set_option autoImplicit false

/-! A complete manual 4-by-4 word product, low/high split, four-fold
reduction, high-half addition and five-word subtraction/restore. This
normal form has exact raw semantics as well as a canonical-input theorem.
Literal-instruction schedule refinement is a separate source bridge. -/
namespace Cryptopals.P256MontgomeryProduct

open P256CarryLimb
open P256MontgomeryFold (prime)

def expand (left right : Words) : Nat := WordSchoolbookProduct.pack radix
  (WordSchoolbookProduct.multiply radix (LimbSourceLayout.wordsList left) (LimbSourceLayout.wordsList right))

theorem words_bounded (words : Words) (within : bounded words) :
    WordSchoolbookProduct.Bounded radix (LimbSourceLayout.wordsList words) := by
  rcases within with ⟨h0, h1, h2, h3⟩
  simp_all [WordSchoolbookProduct.Bounded, LimbSourceLayout.wordsList]

theorem words_pack (words : Words) :
    WordSchoolbookProduct.pack radix (LimbSourceLayout.wordsList words) = pack words := by
  simp only [WordSchoolbookProduct.pack, LimbSourceLayout.wordsList, pack]
  ring

theorem expand_value (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    expand left right = pack left * pack right := by
  have product := WordSchoolbookProduct.multiply_contract radix
    (LimbSourceLayout.wordsList left) (LimbSourceLayout.wordsList right) (by decide)
    (words_bounded left leftBound) (words_bounded right rightBound)
  exact product.2.2.trans (congrArg₂ (fun l r : Nat => l * r) (words_pack left) (words_pack right))

theorem product_bound (bound left right : Nat) (leftBound : left < bound) (rightBound : right < bound) :
    left * right < bound * bound := by nlinarith

def reduceValue (value : Nat) : Words :=
  P256MontgomeryFinish.reduce (unpack (value % radix ^ 4)) (unpack (value / radix ^ 4))

theorem reduce_value_contract (value : Nat) (within : value < radix ^ 4 * radix ^ 4) :
    bounded (reduceValue value) ∧ pack (reduceValue value) =
      WordMontgomeryReduction.select (radix ^ 4) prime (WordMontgomeryReduction.run radix prime 4 value) := by
  have positive : 0 < radix ^ 4 := pow_pos (by decide : 0 < radix) 4
  have lowBound := Nat.mod_lt value positive
  have highBound : value / radix ^ 4 < radix ^ 4 := (Nat.div_lt_iff_lt_mul positive).2 within
  have combined : pack (unpack (value % radix ^ 4)) + radix ^ 4 * pack (unpack (value / radix ^ 4)) = value := by
    rw [pack_unpack _ lowBound, pack_unpack _ highBound]
    exact Nat.mod_add_div _ _
  have reduced := P256MontgomeryFinish.reduce_contract (unpack (value % radix ^ 4)) (unpack (value / radix ^ 4))
    (unpack_bounded _) (unpack_bounded _)
  exact ⟨reduced.1, reduced.2.trans (congrArg (fun x => WordMontgomeryReduction.select (radix ^ 4) prime
    (WordMontgomeryReduction.run radix prime 4 x)) combined)⟩

def multiply (left right : Words) : Words := reduceValue (expand left right)

theorem multiply_contract (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    bounded (multiply left right) ∧ pack (multiply left right) =
      WordMontgomeryReduction.select (radix ^ 4) prime
        (WordMontgomeryReduction.run radix prime 4 (pack left * pack right)) := by
  have expanded := expand_value left right leftBound rightBound
  have fits := product_bound (radix ^ 4) (pack left) (pack right)
    (pack_lt_radix_four left leftBound) (pack_lt_radix_four right rightBound)
  have reduced := reduce_value_contract (expand left right) (expanded ▸ fits)
  exact ⟨reduced.1, reduced.2.trans (congrArg (fun value => WordMontgomeryReduction.select (radix ^ 4) prime
    (WordMontgomeryReduction.run radix prime 4 value)) expanded)⟩

theorem multiply_canonical (left right : Words) (leftBound : bounded left) (rightBound : bounded right)
    (leftCanonical : pack left < prime) (rightCanonical : pack right < prime) :
    pack (multiply left right) < prime := by
  rw [(multiply_contract left right leftBound rightBound).2]
  exact WordMontgomeryReduction.reduced_product_canonical radix prime P256MontgomeryFold.coefficient 4
    (pack left) (pack right) (by decide) P256MontgomeryFold.parameter_identity
    P256MontgomeryFold.parameter_bounds.2.2.2 leftCanonical rightCanonical

theorem multiply_modEq (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    radix ^ 4 * pack (multiply left right) ≡ pack left * pack right [MOD prime] := by
  rw [(multiply_contract left right leftBound rightBound).2]
  exact WordMontgomeryReduction.reduced_product_modEq radix prime P256MontgomeryFold.coefficient 4
    (pack left) (pack right) (by decide) P256MontgomeryFold.parameter_identity
    P256MontgomeryFold.parameter_bounds.2.2.2 (pack_lt_radix_four left leftBound) (pack_lt_radix_four right rightBound)

theorem multiply_canonical_iff (left right : Words) (leftBound : bounded left) (rightBound : bounded right) :
    pack (multiply left right) < prime ↔
      WordMontgomeryReduction.run radix prime 4 (pack left * pack right) < 2 * prime := by
  rw [(multiply_contract left right leftBound rightBound).2]
  exact WordMontgomeryReduction.selected_canonical_iff _ _ _ P256MontgomeryFold.parameter_bounds.2.2.2
    (WordMontgomeryReduction.raw_run_bound radix prime P256MontgomeryFold.coefficient 4 _ (by decide)
      P256MontgomeryFold.parameter_identity
      (product_bound (radix ^ 4) (pack left) (pack right) (pack_lt_radix_four left leftBound) (pack_lt_radix_four right rightBound)))

theorem square_expansion (a0 a1 a2 a3 base : Nat) :
    (a0 + base * a1 + base ^ 2 * a2 + base ^ 3 * a3) ^ 2 =
      a0 ^ 2 + base ^ 2 * a1 ^ 2 + base ^ 4 * a2 ^ 2 + base ^ 6 * a3 ^ 2 +
      2 * base * (a0 * a1 + base * (a0 * a2) + base ^ 2 * (a0 * a3 + a1 * a2) +
        base ^ 3 * (a1 * a3) + base ^ 4 * (a2 * a3)) := by ring

end Cryptopals.P256MontgomeryProduct
