import SchoofPsi13FastProof

/-! Source-shaped quadratic-ring products over the published Ψ₁₁ quotient,
    with each polynomial product routed through the checked fast reducer. -/
namespace Cryptopals.SchoofPsi13FastPair

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate

abbrev field : ℕ := 233970423115425145524320034830162017933

def cubic : List Int := [11279326, -95051, 0, 1]

def add (left right : List Int) : List Int :=
  normalizeFieldArray field (sourceIntegerAdd field left right)

def mul (left right : List Int) : List Int :=
  Cryptopals.SchoofPsi13FastProof.mulMod left right

def pairMul (left right : Pair (List Int)) : Pair (List Int) :=
  ⟨add (mul left.constant right.constant)
      (mul (mul left.timesY right.timesY) cubic),
    add (mul left.constant right.timesY)
      (mul left.timesY right.constant)⟩

theorem mul_nil_left (values : List Int) : mul [] values = [] := by
  simp [mul, Cryptopals.SchoofPsi13FastProof.mulMod,
    Cryptopals.SchoofKaratsuba.karatsuba, normalizeFieldArray,
    reduceIntegerCoefficients, trimIntegerHighZeros]

theorem mul_nil_right (values : List Int) : mul values [] = [] := by
  simp [mul, Cryptopals.SchoofPsi13FastProof.mulMod,
    Cryptopals.SchoofKaratsuba.karatsuba, normalizeFieldArray,
    reduceIntegerCoefficients, trimIntegerHighZeros]

theorem pairMul_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (left right : Pair (List Int))
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (fromCoefficients (castCoefficients field cubic)).eval₂ hom x) :
    integerPairAt field hom x y (pairMul left right) =
      integerPairAt field hom x y left *
        integerPairAt field hom x y right := by
  let denote (values : List Int) :=
    (fromCoefficients (castCoefficients field values)).eval₂ hom x
  have mulMeaning (a b : List Int) :
      denote (mul a b) = denote a * denote b :=
    Cryptopals.SchoofPsi13FastProof.mulMod_at_root hom x a b root
  have addMeaning (a b : List Int) :
      denote (add a b) = denote a + denote b := by
    simp only [denote, add, normalizeFieldArray_polynomial,
      sourceIntegerAdd_correct, Polynomial.eval₂_add]
  simp only [pairMul, integerPairAt]
  change denote (add (mul left.constant right.constant)
      (mul (mul left.timesY right.timesY) cubic)) +
    denote (add (mul left.constant right.timesY)
      (mul left.timesY right.constant)) * y = _
  rw [addMeaning, addMeaning, mulMeaning, mulMeaning, mulMeaning,
    mulMeaning, mulMeaning]
  change _ = (denote left.constant + denote left.timesY * y) *
    (denote right.constant + denote right.timesY * y)
  change y * y = denote cubic at curve
  rw [← curve]
  ring

end Cryptopals.SchoofPsi13FastPair
