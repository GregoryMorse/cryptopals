import GF128WordGCD

set_option autoImplicit false

/-! Canonical coefficient lists have unique polynomial meaning. These
identities connect source word-list guards to field-polynomial statements;
they use the manual trim, division and gcd operations. -/
namespace Cryptopals.PolynomialWordCanonical

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

theorem canonical_tail (head : Word) (tail : List Word)
    (canonical : trimWords (head :: tail) = head :: tail) : trimWords tail = tail := by
  simp only [trimWords] at canonical
  split at canonical
  · contradiction
  · exact (List.cons.inj canonical).2

theorem denote_zero_iff (value : List Word) : denote value = 0 ↔ trimWords value = [] := by
  constructor
  · intro zero
    by_contra nonempty
    exact denote_nonzero_of_trim_nonempty value nonempty zero
  · intro empty
    rw [← denote_trimWords, empty]
    rfl

theorem canonical_injective (left right : List Word)
    (leftCanonical : trimWords left = left) (rightCanonical : trimWords right = right)
    (same : denote left = denote right) : left = right := by
  induction left generalizing right with
  | nil =>
    have zero : denote right = 0 := same.symm
    have empty := (denote_zero_iff right).mp zero
    rw [rightCanonical] at empty
    exact empty.symm
  | cons head tail ih =>
    cases right with
    | nil =>
      have empty := (denote_zero_iff (head :: tail)).mp same
      rw [leftCanonical] at empty
      contradiction
    | cons other rest =>
      have constant := congrArg (fun p : Polynomial Field => p.coeff 0) same
      have coefficients : GF128Rabin.wordToField head = GF128Rabin.wordToField other := by
        simpa only [denote, coeff_add, coeff_C_zero, coeff_X_mul_zero, add_zero] using constant
      have heads := GF128Rabin.wordToField_bijective.1 coefficients
      subst other
      have multiplied : X * denote tail = X * denote rest :=
        add_left_cancel (show C (GF128Rabin.wordToField head) + X * denote tail =
          C (GF128Rabin.wordToField head) + X * denote rest from same)
      have tails : denote tail = denote rest := mul_left_cancel₀ X_ne_zero multiplied
      exact congrArg (List.cons head)
        (ih rest (canonical_tail head tail leftCanonical) (canonical_tail head rest rightCanonical) tails)

theorem trim_eq_iff (left right : List Word) :
    trimWords left = trimWords right ↔ denote left = denote right := by
  constructor
  · intro same
    have interpreted := congrArg denote same
    simpa only [denote_trimWords] using interpreted
  · intro same
    apply canonical_injective _ _ (trimWords_idempotent left) (trimWords_idempotent right)
    simpa only [denote_trimWords] using same

theorem denote_one : denote ([1] : List Word) = 1 := by
  simp only [denote, mul_zero, add_zero, GF128Rabin.wordToField_one, map_one]

theorem canonical_one_iff (value : List Word) (canonical : trimWords value = value) :
    value = [1] ↔ denote value = 1 := by
  constructor
  · rintro rfl
    exact denote_one
  · intro one
    exact canonical_injective value [1] canonical (by decide +kernel) (one.trans denote_one.symm)

theorem monic_nonunit_iff_degree (value : List Word) (canonical : trimWords value = value)
    (monic : (denote value).Monic) : value ≠ [1] ↔ 0 < (denote value).natDegree := by
  have unit : value = [1] ↔ (denote value).natDegree = 0 :=
    (canonical_one_iff value canonical).trans monic.natDegree_eq_zero.symm
  simpa only [Nat.pos_iff_ne_zero] using not_congr unit

theorem monic_gcd_congruent (modulus left right : List Word)
    (nonempty : trimWords modulus ≠ [])
    (congruent : denote modulus ∣ denote left - denote right) :
    denote (monicGcdWords modulus left) = denote (monicGcdWords modulus right) := by
  have first := monicGcdWords_universal modulus left
  have second := monicGcdWords_universal modulus right
  have firstMonic := monicGcdWords_is_monic modulus left
    (monicGcdWords_nonempty_of_left modulus left nonempty)
  have secondMonic := monicGcdWords_is_monic modulus right
    (monicGcdWords_nonempty_of_left modulus right nonempty)
  have firstRight : denote (monicGcdWords modulus left) ∣ denote right := by
    have difference := dvd_sub first.2.1 (first.1.trans congruent)
    convert difference using 1
    ring
  have secondLeft : denote (monicGcdWords modulus right) ∣ denote left := by
    have sum := dvd_add second.2.1 (second.1.trans congruent)
    convert sum using 1
    ring
  have forward := second.2.2 _ first.1 firstRight
  have backward := first.2.2 _ second.1 secondLeft
  exact Polynomial.eq_of_dvd_of_natDegree_le_of_leadingCoeff forward
    (Polynomial.natDegree_le_of_dvd backward firstMonic.ne_zero)
    (firstMonic.trans secondMonic.symm)

theorem monic_gcd_words_congruent (modulus left right : List Word)
    (nonempty : trimWords modulus ≠ [])
    (congruent : denote modulus ∣ denote left - denote right) :
    monicGcdWords modulus left = monicGcdWords modulus right :=
  canonical_injective _ _ (monicGcdWords_canonical modulus left)
    (monicGcdWords_canonical modulus right)
    (monic_gcd_congruent modulus left right nonempty congruent)

theorem divide_unit (value : List Word) (canonical : trimWords value = value) :
    (divideWords value [1] (by decide +kernel)).1 = value := by
  have exactDivision := divideWords_exact_of_dvd value [1] (by decide +kernel)
    (by rw [denote_one]; exact one_dvd _)
  apply canonical_injective _ value
    (divideWords_canonical value [1] (by decide +kernel)).1 canonical
  simpa only [denote_one, one_mul] using exactDivision.2

end Cryptopals.PolynomialWordCanonical
