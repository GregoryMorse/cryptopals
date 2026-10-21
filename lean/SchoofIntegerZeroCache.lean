import SchoofIntegerZeroTest
import SchoofInverseBridge

/-! Successful manual norm inverses justify a component-local unit cache.
The cache stores only positive certificates, and its returned zero test
agrees with the uncached source-gcd model. No inverse or cache axiom is used. -/
namespace Cryptopals.SchoofIntegerZeroCache

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerZeroTest
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofInverseBridge

/-- The actual remainder-one guard implies the source gcd's unit branch. -/
theorem gcd_one_of_inverse_guard (p : Nat) [Fact (Nat.Prime p)]
    (initial value inverse : List Int)
    (accepted : (sourceDivisionResult p initial
      (multiplyIntegerLoops p value inverse) 1 1 (by simp)).2 = [1]) :
    sourceMonicGcd p value (initial ++ [1]) = [1] := by
  have certificate := sourceDivisionResult_inverse_certificate p
    initial value inverse 1 1 (by simp) accepted
  let m := fromCoefficients (castCoefficients p (initial ++ [1]))
  let v := fromCoefficients (castCoefficients p value)
  let i := fromCoefficients (castCoefficients p inverse)
  let q := fromCoefficients (castCoefficients p
    (sourceDivisionResult p initial (multiplyIntegerLoops p value inverse)
      1 1 (by simp)).1)
  have coprime : IsCoprime m v := by
    refine ⟨-q, i, ?_⟩
    change v * i = m * q + 1 at certificate
    linear_combination certificate
  exact (sourceMonicGcd_eq_one_iff_gcd_isUnit p value (initial ++ [1])).mpr
    (EuclideanDomain.gcd_isUnit_iff.mpr coprime)

/-- The source-shaped inverse succeeds exactly on unit gcds, for canonical
positive-degree components. The forward direction needs no canonicality. -/
theorem inverse_guard_exists_iff_gcd_one (p : Nat) [Fact (Nat.Prime p)]
    (initial value : List Int) (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (valueCanonical : normalizeFieldArray p value = value) :
    (∃ inverse : List Int,
      (sourceDivisionResult p initial (multiplyIntegerLoops p value inverse)
        1 1 (by simp)).2 = [1]) ↔
      sourceMonicGcd p value (initial ++ [1]) = [1] := by
  constructor
  · rintro ⟨inverse, accepted⟩
    exact gcd_one_of_inverse_guard p initial value inverse accepted
  · intro unit
    obtain ⟨finalC, lead, inverseLead, found, remainderOne, reconstruction⟩ :=
      source_inverse_mod_checked p initial value positive
        parentCanonical valueCanonical unit
    exact ⟨(sourceDivisionResult p initial
      (multiplyIntegerLoops p finalC [inverseLead]) 1 1 (by simp)).2,
      remainderOne⟩

/-- The validity predicate is tied to this exact component and norm. -/
structure Cache (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) where
  entries : List Coordinate
  valid : ∀ value ∈ entries, sourceMonicGcd p (norm value) (initial ++ [1]) = [1]

def empty (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) : Cache p initial norm :=
  ⟨[], by simp⟩

def insert (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm)
    (value : Coordinate)
    (unit : sourceMonicGcd p (norm value) (initial ++ [1]) = [1]) :
    Cache p initial norm where
  entries := value :: cache.entries
  valid := by
    intro candidate member
    rcases List.mem_cons.mp member with rfl | prior
    · exact unit
    · exact cache.valid candidate prior

/-- A new positive entry is justified by the host's checked inverse guard. -/
def insertFromInverse (p : Nat) [Fact (Nat.Prime p)] (initial : List Int)
    (norm : Coordinate → List Int) (cache : Cache p initial norm)
    (value : Coordinate) (inverse : List Int)
    (accepted : (sourceDivisionResult p initial
      (multiplyIntegerLoops p (norm value) inverse) 1 1 (by simp)).2 = [1]) :
    Cache p initial norm :=
  insert p initial norm cache value
    (gcd_one_of_inverse_guard p initial (norm value) inverse accepted)

noncomputable def cachedZeroTest (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) : Option Bool := by
  classical
  exact if value.constant = [] ∧ value.timesY = [] then some true
    else if value ∈ cache.entries then some false
    else if sourceMonicGcd p (norm value) (initial ++ [1]) = [1] then some false
    else none

theorem cachedZeroTest_eq_uncached (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) :
    cachedZeroTest p initial norm cache value = zeroTestWith p initial norm value := by
  classical
  by_cases isEmpty : value.constant = [] ∧ value.timesY = []
  · simp only [cachedZeroTest, zeroTestWith, ite_eq_left isEmpty]
  · by_cases hit : value ∈ cache.entries
    · simp only [cachedZeroTest, zeroTestWith, ite_eq_right isEmpty,
        ite_eq_left hit, ite_eq_left (cache.valid value hit)]
    · simp only [cachedZeroTest, zeroTestWith, ite_eq_right isEmpty, ite_eq_right hit]

theorem cachedZeroTest_sound (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial f : List Int) (norm : Coordinate → List Int)
    (cache : Cache p initial norm) (value : Coordinate) (x y : E) (result : Bool)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (normMeaning : (fromCoefficients (castCoefficients p (norm value))).eval₂ hom x =
      (fromCoefficients (castCoefficients p value.constant)).eval₂ hom x ^ 2 -
        (fromCoefficients (castCoefficients p value.timesY)).eval₂ hom x ^ 2 *
          (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (returned : cachedZeroTest p initial norm cache value = some result) :
    integerPairAt p hom x y value = 0 ↔ result = true := by
  rw [cachedZeroTest_eq_uncached] at returned
  exact zeroTestWith_sound p hom initial f norm value x y result
    root curve normMeaning returned

theorem pythonCachedZeroTest_sound (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial f : List Int)
    (cache : Cache p initial
      (fun v => pythonReducedNorm p initial 1 1 v.constant v.timesY f))
    (value : Coordinate) (x y : E) (result : Bool)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (returned : cachedZeroTest p initial _ cache value = some result) :
    integerPairAt p hom x y value = 0 ↔ result = true :=
  cachedZeroTest_sound p hom initial f _ cache value x y result root curve
    (pythonNorm_at_root p hom initial value.constant value.timesY f x root) returned

theorem csharpCachedZeroTest_sound (p : Nat) [Fact (Nat.Prime p)]
    {E : Type*} [Field E] (hom : ZMod p →+* E)
    (initial f : List Int)
    (cache : Cache p initial
      (fun v => csharpReducedNorm p initial 1 1 v.constant v.timesY f))
    (value : Coordinate) (x y : E) (result : Bool)
    (root : (fromCoefficients (castCoefficients p (initial ++ [1]))).eval₂ hom x = 0)
    (curve : y * y = (fromCoefficients (castCoefficients p f)).eval₂ hom x)
    (returned : cachedZeroTest p initial _ cache value = some result) :
    integerPairAt p hom x y value = 0 ↔ result = true :=
  cachedZeroTest_sound p hom initial f _ cache value x y result root curve
    (csharpNorm_at_root p hom initial value.constant value.timesY f x root) returned

end Cryptopals.SchoofIntegerZeroCache
