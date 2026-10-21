import SchoofIntegerProjective

/-! Instantiate the projective operation interface with the manual low-first
integer arrays, the two host reducers, and their certified unit caches. -/
namespace Cryptopals.SchoofIntegerOperations

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerProjective
open Cryptopals.SchoofComponentSplit

def integerOps (p : Nat) (reduce : List Int → List Int) (f : List Int)
    (zeroTest : Coordinate → Option Bool) : Arithmetic Coordinate where
  zero := ⟨[], []⟩
  one := integerPairOne
  add := fun left right =>
    ⟨reduce (sourceIntegerAdd p left.constant right.constant),
      reduce (sourceIntegerAdd p left.timesY right.timesY)⟩
  neg := fun value =>
    ⟨sourceIntegerNeg p value.constant, sourceIntegerNeg p value.timesY⟩
  mul := integerPairMulWith p reduce f
  scale := fun value n => integerPairMulWith p reduce f value
    ⟨reduceIntegerCoefficients p [Int.ofNat n], []⟩
  isZero := zeroTest

theorem integerOps_laws (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (reduce : List Int → List Int) (f : List Int)
    (zeroTest : Coordinate → Option Bool)
    (reduceMeaning : ∀ values,
      (fromCoefficients (castCoefficients p (reduce values))).eval₂ hom x =
        (fromCoefficients (castCoefficients p values)).eval₂ hom x)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (zeroMeaning : ∀ value result, zeroTest value = some result →
      (integerPairAt p hom x y value = 0 ↔ result = true)) :
    Laws (integerOps p reduce f zeroTest) (integerPairAt p hom x y) := by
  constructor
  · simp [integerOps, integerPairAt, castCoefficients, fromCoefficients_empty]
  · exact integerPairOne_at_root p hom x y
  · intro left right
    simp only [integerOps, integerPairAt, reduceMeaning, sourceIntegerAdd_correct,
      Polynomial.eval₂_add]
    ring
  · intro value
    simp only [integerOps, integerPairAt, sourceIntegerNeg_correct, Polynomial.eval₂_neg]
    ring
  · intro left right
    exact integerPairMulWith_at_root p hom x y reduce f left right reduceMeaning curve
  · intro value n
    change integerPairAt p hom x y
      (integerPairMulWith p reduce f value
        ⟨reduceIntegerCoefficients p [Int.ofNat n], []⟩) = _
    rw [integerPairMulWith_at_root p hom x y reduce f value _ reduceMeaning curve]
    have scalar : integerPairAt p hom x y
        ⟨reduceIntegerCoefficients p [Int.ofNat n], []⟩ = (n : K) := by
      simp [integerPairAt, cast_reduceIntegerCoefficients, castCoefficients,
        fromCoefficients_cons, fromCoefficients_empty]
    rw [scalar, _root_.mul_comm]
  · exact zeroMeaning

noncomputable def pythonOps (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f)) :
    Arithmetic Coordinate :=
  integerOps p (pythonTorsionReduce p initial 1 1) f
    (SchoofIntegerZeroCache.cachedZeroTest p initial _ cache)

noncomputable def csharpOps (p : Nat) [Fact (Nat.Prime p)]
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f)) :
    Arithmetic Coordinate :=
  integerOps p (csharpTorsionReduce p initial 1 1) f
    (SchoofIntegerZeroCache.cachedZeroTest p initial _ cache)

theorem pythonOps_laws (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] (hom : ZMod p →+* K)
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f))
    (x y : K)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    Laws (pythonOps p initial f cache) (integerPairAt p hom x y) := by
  apply integerOps_laws p hom x y _ f _
  · intro values
    apply pythonTorsionReduce_at_root p hom initial values 1 1 x (by simp)
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one]
      using root
  · exact curve
  · intro value result returned
    exact SchoofIntegerZeroCache.pythonCachedZeroTest_sound p hom initial f cache
      value x y result root curve returned

theorem csharpOps_laws (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] (hom : ZMod p →+* K)
    (initial f : List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f))
    (x y : K)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x) :
    Laws (csharpOps p initial f cache) (integerPairAt p hom x y) := by
  apply integerOps_laws p hom x y _ f _
  · intro values
    apply csharpTorsionReduce_at_root p hom initial values 1 1 x (by simp)
    simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one]
      using root
  · exact curve
  · intro value result returned
    exact SchoofIntegerZeroCache.csharpCachedZeroTest_sound p hom initial f cache
      value x y result root curve returned

end Cryptopals.SchoofIntegerOperations
