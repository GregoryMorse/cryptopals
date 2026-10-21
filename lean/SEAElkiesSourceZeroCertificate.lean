import SEAElkiesSourceBranchTrace
import SchoofCheckedDecision
import SchoofSourceSplitSelection
import SchoofIntegerZeroCache

set_option autoImplicit false

/-! Certificates for the Python/C# torsion-component `_is_zero` / `IsZero`
return paths. A false result uses the literal reduced-norm inverse remainder
check, while a true result uses the hosts' canonical empty arrays. -/
namespace Cryptopals.SEAElkiesSourceZeroCertificate

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofPairProjective SchoofIntegerCertificate
open SEAElkiesSourceBranchTrace
open SchoofCheckedDecision SchoofSplitTermination
open SchoofIntegerZeroCache

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem pair_ne_zero_of_nonempty (p : Nat) [Fact (Nat.Prime p)]
    (u v : List Int)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ []) :
    (⟨poly p u, poly p v⟩ : Pair (Polynomial (ZMod p))) ≠
      SchoofTorsionRing.zero := by
  intro equal
  have uZero : poly p u = 0 := by
    simpa [SchoofTorsionRing.zero] using
      congrArg (fun value : Pair (Polynomial (ZMod p)) => value.constant) equal
  have vZero : poly p v = 0 := by
    simpa [SchoofTorsionRing.zero] using
      congrArg (fun value : Pair (Polynomial (ZMod p)) => value.timesY) equal
  have uEmpty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p u).2 uZero
  have vEmpty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p v).2 vZero
  rw [uCanonical] at uEmpty
  rw [vCanonical] at vEmpty
  exact nonempty.elim (fun notEmpty => notEmpty uEmpty)
    (fun notEmpty => notEmpty vEmpty)

theorem true_of_empty (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int) (uEmpty : u = []) (vEmpty : v = []) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ true := by
  subst u
  subst v
  exact ValueDecision.isZero rfl

theorem false_of_checked_value (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (checked : CheckedValue (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  have nonzero := pair_ne_zero_of_nonempty p u v
    uCanonical vCanonical nonempty
  rcases checked with equal | ⟨inverse, quotient, identity⟩
  · exact (nonzero equal).elim
  · exact ValueDecision.isUnit nonzero inverse quotient identity

theorem python_false_of_inverse_check (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f inverse : List Int)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (remainderOne :
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p
          (pythonReducedNorm p initial 1 1 u v f) inverse)
        1 1 (by simp)).2 = [1]) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  exact false_of_checked_value p initial u v f uCanonical vCanonical
    nonempty (pythonCheckedValue_of_inverse_success p initial u v f
      inverse remainderOne)

theorem csharp_false_of_inverse_check (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f inverse : List Int)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (remainderOne :
      (sourceDivisionResult p initial
        (multiplyIntegerLoops p
          (csharpReducedNorm p initial 1 1 u v f) inverse)
        1 1 (by simp)).2 = [1]) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  exact false_of_checked_value p initial u v f uCanonical vCanonical
    nonempty (csharpCheckedValue_of_inverse_success p initial u v f
      inverse remainderOne)

theorem false_of_checked_inverse (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (model : SchoofSourceSplitSelection.NormModel p initial f)
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (checked : CheckedInverse p initial (model.norm u v)) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  obtain ⟨inverse, quotient, identity⟩ :=
    checkedInverse_bezout p initial (model.norm u v) checked
  have proved : CheckedValue (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ :=
    checkedValue_of_reduced_norm_inverse
      (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ (poly p (model.norm u v))
      inverse quotient (model.meaning u v) identity
  exact false_of_checked_value p initial u v f uCanonical vCanonical
    nonempty proved

theorem false_of_valid_cache_hit (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (model : SchoofSourceSplitSelection.NormModel p initial f)
    (cache : Cache p initial
      (fun value => model.norm value.constant value.timesY))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (hit : (⟨u, v⟩ : SchoofIntegerZeroTest.Coordinate) ∈ cache.entries) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  have checked := checkedInverse_of_unit p initial (model.norm u v)
    positive parentCanonical (model.canonical u v) (cache.valid ⟨u, v⟩ hit)
  exact false_of_checked_inverse p initial u v f model
    uCanonical vCanonical nonempty checked

theorem python_false_of_cache_hit (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (cache : Cache p initial (fun value =>
      pythonReducedNorm p initial 1 1 value.constant value.timesY f))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (hit : (⟨u, v⟩ : SchoofIntegerZeroTest.Coordinate) ∈ cache.entries) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  exact false_of_valid_cache_hit p initial u v f
    (SchoofSourceSplitSelection.pythonModel p initial f) cache
    positive parentCanonical uCanonical vCanonical nonempty hit

theorem csharp_false_of_cache_hit (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (cache : Cache p initial (fun value =>
      csharpReducedNorm p initial 1 1 value.constant value.timesY f))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (nonempty : u ≠ [] ∨ v ≠ [])
    (hit : (⟨u, v⟩ : SchoofIntegerZeroTest.Coordinate) ∈ cache.entries) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false := by
  exact false_of_valid_cache_hit p initial u v f
    (SchoofSourceSplitSelection.csharpModel p initial f) cache
    positive parentCanonical uCanonical vCanonical nonempty hit

/-- The source-shaped cached zero test has no unchecked Boolean return:
    empty, cached unit and freshly checked unit are its only normal paths. -/
theorem cached_zero_result_decision (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f : List Int)
    (model : SchoofSourceSplitSelection.NormModel p initial f)
    (cache : Cache p initial
      (fun value => model.norm value.constant value.timesY))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (bit : Bool)
    (returned : cachedZeroTest p initial _ cache ⟨u, v⟩ = some bit) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ bit := by
  classical
  by_cases empty : u = [] ∧ v = []
  · have bitTrue : bit = true := by
      simpa [cachedZeroTest, empty] using returned.symm
    subst bit
    exact true_of_empty p initial u v f empty.1 empty.2
  · have nonempty : u ≠ [] ∨ v ≠ [] := not_and_or.mp empty
    by_cases hit : (⟨u, v⟩ : SchoofIntegerZeroTest.Coordinate) ∈ cache.entries
    · have bitFalse : bit = false := by
        simpa [cachedZeroTest, empty, hit] using returned.symm
      subst bit
      exact false_of_valid_cache_hit p initial u v f model cache
        positive parentCanonical uCanonical vCanonical nonempty hit
    · by_cases unit : sourceMonicGcd p (model.norm u v)
        (initial ++ [1]) = [1]
      · have bitFalse : bit = false := by
          simpa [cachedZeroTest, empty, hit, unit] using returned.symm
        subst bit
        have checked := checkedInverse_of_unit p initial (model.norm u v)
          positive parentCanonical (model.canonical u v) unit
        exact false_of_checked_inverse p initial u v f model
          uCanonical vCanonical nonempty checked
      · simp [cachedZeroTest, empty, hit, unit] at returned

theorem python_quadratic_zero_unit_or_split (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentSquarefree : Squarefree (poly p (initial ++ [1])))
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ true ∨
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false ∨
    Nonempty (RuntimeSplit (poly p f)
      ⟨poly p (initial ++ [1]), none⟩) := by
  classical
  by_cases empty : u = [] ∧ v = []
  · exact Or.inl (true_of_empty p initial u v f empty.1 empty.2)
  · have nonempty : u ≠ [] ∨ v ≠ [] := not_and_or.mp empty
    rcases python_checked_quadratic_decision p initial u v f
      positive parentCanonical uCanonical vCanonical parentSquarefree
      uBound vBound with zero | unit | split
    · exact (empty zero).elim
    · exact Or.inr (Or.inl (false_of_checked_inverse p initial u v f
        (SchoofSourceSplitSelection.pythonModel p initial f)
        uCanonical vCanonical nonempty unit))
    · exact Or.inr (Or.inr split)

theorem csharp_quadratic_zero_unit_or_split (p : Nat)
    [Fact (Nat.Prime p)] (initial u v f : List Int)
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (parentSquarefree : Squarefree (poly p (initial ++ [1])))
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ true ∨
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ false ∨
    Nonempty (RuntimeSplit (poly p f)
      ⟨poly p (initial ++ [1]), none⟩) := by
  classical
  by_cases empty : u = [] ∧ v = []
  · exact Or.inl (true_of_empty p initial u v f empty.1 empty.2)
  · have nonempty : u ≠ [] ∨ v ≠ [] := not_and_or.mp empty
    rcases csharp_checked_quadratic_decision p initial u v f
      positive parentCanonical uCanonical vCanonical parentSquarefree
      uBound vBound with zero | unit | split
    · exact (empty zero).elim
    · exact Or.inr (Or.inl (false_of_checked_inverse p initial u v f
        (SchoofSourceSplitSelection.csharpModel p initial f)
        uCanonical vCanonical nonempty unit))
    · exact Or.inr (Or.inr split)

theorem python_linear_zero_unit_or_split (p : Nat)
    [Fact (Nat.Prime p)] (initial u f : List Int)
    (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (squarefree : Squarefree (poly p (initial ++ [1])))
    (uBound : u.length ≤ initial.length) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p ([] : List Int)⟩ true ∨
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p ([] : List Int)⟩ false ∨
    Nonempty (RuntimeSplit (poly p f)
      ⟨poly p (initial ++ [1]), some yRoot⟩) := by
  classical
  by_cases empty : u = []
  · exact Or.inl (true_of_empty p initial u [] f empty rfl)
  · rcases python_checked_linear_decision p initial u f yRoot
      positive parentCanonical uCanonical squarefree uBound with
      zero | unit | split
    · exact (empty zero).elim
    · exact Or.inr (Or.inl (false_of_checked_inverse p initial u [] f
        (SchoofSourceSplitSelection.pythonModel p initial f)
        uCanonical rfl (Or.inl empty) unit))
    · exact Or.inr (Or.inr split)

theorem csharp_linear_zero_unit_or_split (p : Nat)
    [Fact (Nat.Prime p)] (initial u f : List Int)
    (yRoot : Polynomial (ZMod p))
    (positive : 0 < initial.length)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (squarefree : Squarefree (poly p (initial ++ [1])))
    (uBound : u.length ≤ initial.length) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p ([] : List Int)⟩ true ∨
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p ([] : List Int)⟩ false ∨
    Nonempty (RuntimeSplit (poly p f)
      ⟨poly p (initial ++ [1]), some yRoot⟩) := by
  classical
  by_cases empty : u = []
  · exact Or.inl (true_of_empty p initial u [] f empty rfl)
  · rcases csharp_checked_linear_decision p initial u f yRoot
      positive parentCanonical uCanonical squarefree uBound with
      zero | unit | split
    · exact (empty zero).elim
    · exact Or.inr (Or.inl (false_of_checked_inverse p initial u [] f
        (SchoofSourceSplitSelection.csharpModel p initial f)
        uCanonical rfl (Or.inl empty) unit))
    · exact Or.inr (Or.inr split)

end Cryptopals.SEAElkiesSourceZeroCertificate
