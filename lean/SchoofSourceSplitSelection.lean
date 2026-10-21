import SchoofIntegerSplitInvariant
import SchoofInverseBridge
import SchoofIntegerZeroCache

/-! The source's actual branch order, with explicit witnesses for each
returned pair of children. Norm-factor, y-factor and sign cases are kept
distinct. A repeated-sign or nilpotent error cannot be silently omitted. -/
namespace Cryptopals.SchoofSourceSplitSelection

open Polynomial
open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofIntegerCertificate
open Cryptopals.SchoofSplitTermination
open Cryptopals.SchoofComponentInvariant
open Cryptopals.SchoofSourceSplitInvariant
open Cryptopals.SchoofIntegerSplitInvariant

noncomputable abbrev poly (p : Nat) (values : List Int) : Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

structure NormModel (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int) where
  norm : List Int → List Int → List Int
  canonical : ∀ u v, normalizeFieldArray p (norm u v) = norm u v
  short : ∀ u v, (norm u v).length < (initial ++ [1]).length
  meaning : ∀ u v, poly p (norm u v) =
    (poly p u ^ 2 - poly p v ^ 2 * poly p f) %ₘ poly p (initial ++ [1])

def pythonModel (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int) : NormModel p initial f where
  norm := fun u v => pythonReducedNorm p initial 1 1 u v f
  canonical := fun u v => pythonReducedNorm_canonical p initial u v f 1 1
  short := fun u v => pythonReducedNorm_short p initial u v f 1 1
  meaning := by
    intro u v
    simpa only [integerNorm_correct, normalized_polynomial_is_scaled, Int.cast_one,
      map_one, _root_.mul_one] using pythonReducedNorm_correct p initial u v f 1 1 (by simp)

def csharpModel (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int) : NormModel p initial f where
  norm := fun u v => csharpReducedNorm p initial 1 1 u v f
  canonical := fun u v => csharpReducedNorm_canonical p initial u v f 1 1
  short := fun u v => csharpReducedNorm_short p initial u v f 1 1
  meaning := by
    intro u v
    simpa only [integerNorm_correct, normalized_polynomial_is_scaled, Int.cast_one,
      map_one, _root_.mul_one] using csharpReducedNorm_correct p initial u v f 1 1 (by simp)

theorem NormModel.zero_norm (p : Nat) [Fact (Nat.Prime p)] (initial f : List Int)
    (model : NormModel p initial f) (u v : List Int) (empty : model.norm u v = []) :
    (poly p u ^ 2 - poly p v ^ 2 * poly p f) %ₘ poly p (initial ++ [1]) = 0 := by
  have meaning := model.meaning u v
  rw [empty] at meaning
  exact meaning.symm

inductive Selection (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f norm : List Int) (yRoot : Option (Polynomial (ZMod p))) where
  | normFactor
      (nonunit : sourceMonicGcd p norm (initial ++ [1]) ≠ [1])
      (proper : sourceMonicGcd p norm (initial ++ [1]) ≠ initial ++ [1])
  | coefficientFactor
      (quadratic : yRoot = none)
      (wholeNorm : sourceMonicGcd p norm (initial ++ [1]) = initial ++ [1])
      (normEmpty : norm = [])
      (nonunit : sourceMonicGcd p v (initial ++ [1]) ≠ [1])
      (proper : sourceMonicGcd p v (initial ++ [1]) ≠ initial ++ [1])
  | signs
      (quadratic : yRoot = none)
      (wholeNorm : sourceMonicGcd p norm (initial ++ [1]) = initial ++ [1])
      (normEmpty : norm = [])
      (unitY : sourceMonicGcd p v (initial ++ [1]) = [1])
      (inverse : List Int)
      (inverseOne : (sourceDivisionResult p initial
        (multiplyIntegerLoops p v inverse) 1 1 (by simp)).2 = [1])
      (normZero : (poly p u ^ 2 - poly p v ^ 2 * poly p f) %ₘ poly p (initial ++ [1]) = 0)
      (distinct : (((-poly p u) * poly p inverse) %ₘ poly p (initial ++ [1])) ≠
        -(((-poly p u) * poly p inverse) %ₘ poly p (initial ++ [1])))

noncomputable def Selection.children (p : Nat) [Fact (Nat.Prime p)]
    (initial u v f norm : List Int) (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentMonic : (poly p (initial ++ [1])).Monic)
    (selection : Selection p initial u v f norm yRoot) :
    RuntimeSplit (poly p f) ⟨poly p (initial ++ [1]), yRoot⟩ := by
  cases selection with
  | normFactor nonunit proper =>
    exact RuntimeSplit.ofSourceGcdProperDecision p (poly p f) norm (initial ++ [1]) yRoot
      parentCanonical parentMonic nonunit proper
  | coefficientFactor quadratic _ _ nonunit proper =>
    subst yRoot
    exact RuntimeSplit.ofSourceGcdProperDecision p (poly p f) v (initial ++ [1]) none
      parentCanonical parentMonic nonunit proper
  | signs quadratic _ _ _ inverse inverseOne normZero _ =>
    subst yRoot
    exact RuntimeSplit.ofSignedRoot (poly p (initial ++ [1])) (poly p u) (poly p v)
      (poly p f) (poly p inverse)
      (poly p (sourceDivisionResult p initial (multiplyIntegerLoops p v inverse) 1 1 (by simp)).1)
      normZero (sourceDivisionResult_inverse_certificate p initial v inverse 1 1 (by simp) inverseOne)

theorem Selection.preserved (p : Nat) [Fact (Nat.Prime p)]
    (original : Polynomial (ZMod p)) (initial u v f norm : List Int)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), yRoot⟩)
    (selection : Selection p initial u v f norm yRoot) :
    Preserved original (poly p f)
      (selection.children p initial u v f norm yRoot parentCanonical parentValid.monic) := by
  cases selection with
  | normFactor nonunit proper =>
    exact source_gcd_decision_preserved p original (poly p f) norm (initial ++ [1]) yRoot
      parentValid parentCanonical nonunit proper
  | coefficientFactor quadratic _ _ nonunit proper =>
    subst yRoot
    exact source_gcd_decision_preserved p original (poly p f) v (initial ++ [1]) none
      parentValid parentCanonical nonunit proper
  | signs quadratic _ _ _ inverse inverseOne normZero _ =>
    subst yRoot
    exact signed_root_invariant original _ _ _ _ _ _ parentValid normZero
      (sourceDivisionResult_inverse_certificate p initial v inverse 1 1 (by simp) inverseOne)

/-- Every nonzero failed quadratic zero test selects one of the source's
actual three branches. All factor guards, inverse checks and the repeated
sign check are proved; the nilpotent branch is ruled out by squarefreeness. -/
theorem quadratic_selection_exists (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial u v f : List Int)
    (model : NormModel p initial f)
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), none⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u) (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length) (vBound : v.length ≤ initial.length)
    (nonzeroPair : u ≠ [] ∨ v ≠ [])
    (nonunit : sourceMonicGcd p (model.norm u v) (initial ++ [1]) ≠ [1])
    (twoNonzero : (2 : K) ≠ 0) (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF = poly p (initial ++ [1]) * quotientF + 1) :
    Nonempty (Selection p initial u v f (model.norm u v) none) := by
  by_cases properNorm : sourceMonicGcd p (model.norm u v) (initial ++ [1]) ≠ initial ++ [1]
  · exact ⟨Selection.normFactor nonunit properNorm⟩
  · have wholeNorm : sourceMonicGcd p (model.norm u v) (initial ++ [1]) = initial ++ [1] :=
      not_not.mp properNorm
    have normEmpty := sourceMonicGcd_whole_forces_norm_empty p (model.norm u v)
      (initial ++ [1]) parentCanonical (model.canonical u v)
      (by intro empty; exact parentValid.monic.ne_zero (by rw [empty]; rfl))
      (model.short u v) wholeNorm
    by_cases unitY : sourceMonicGcd p v (initial ++ [1]) = [1]
    · have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
      have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
        simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one]
          using degree.natDegree_eq
      have positive : 0 < initial.length := by
        rw [← degreeEq]
        exact parentValid.positive
      obtain ⟨finalC, lead, inverseLead, _, inverseOne, _⟩ :=
        SchoofInverseBridge.source_inverse_mod_checked p initial v positive
          parentCanonical vCanonical unitY
      let inverse := (sourceDivisionResult p initial
        (multiplyIntegerLoops p finalC [inverseLead]) 1 1 (by simp)).2
      have normZero := model.zero_norm p initial f u v normEmpty
      have inverseCertificate := sourceDivisionResult_inverse_certificate p initial v inverse
        1 1 (by simp) inverseOne
      have localParent := initial_valid (poly p (initial ++ [1])) (poly p f)
        parentValid.monic parentValid.positive
      have distinct := selected_root_ne_neg hom (poly p (initial ++ [1])) (poly p (initial ++ [1]))
        (poly p u) (poly p v) (poly p f) (poly p inverse)
        (poly p (sourceDivisionResult p initial (multiplyIntegerLoops p v inverse) 1 1 (by simp)).1)
        inverseF quotientF localParent twoNonzero normZero inverseCertificate cubicCertificate
      exact ⟨Selection.signs rfl wholeNorm normEmpty unitY inverse inverseOne normZero distinct⟩
    · by_cases properY : sourceMonicGcd p v (initial ++ [1]) ≠ initial ++ [1]
      · exact ⟨Selection.coefficientFactor rfl wholeNorm normEmpty unitY properY⟩
      · have zeroPair := zero_norm_whole_y_forces_zero_pair p (initial ++ [1]) u v f
          (model.norm u v) parentCanonical uCanonical vCanonical parentValid.monic
          (valid_squarefree original (poly p f) _ parentValid originalSquarefree)
          (by simp only [List.length_append, List.length_singleton]; omega)
          (by simp only [List.length_append, List.length_singleton]; omega)
          (model.meaning u v) normEmpty (not_not.mp properY)
        rcases nonzeroPair with nonzeroU | nonzeroV
        · exact False.elim (nonzeroU zeroPair.1)
        · exact False.elim (nonzeroV zeroPair.2)

/-- A projected linear component can take only the first factor branch;
the whole-norm error branch would be a nonzero square-zero residue. -/
theorem linear_selection_exists (p : Nat) [Fact (Nat.Prime p)]
    (original : Polynomial (ZMod p)) (initial u f : List Int)
    (model : NormModel p initial f) (yRoot : Polynomial (ZMod p))
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), some yRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u) (uBound : u.length ≤ initial.length)
    (nonzeroU : u ≠ [])
    (nonunit : sourceMonicGcd p (model.norm u []) (initial ++ [1]) ≠ [1]) :
    Nonempty (Selection p initial u [] f (model.norm u []) (some yRoot)) := by
  by_cases properNorm : sourceMonicGcd p (model.norm u []) (initial ++ [1]) ≠ initial ++ [1]
  · exact ⟨Selection.normFactor nonunit properNorm⟩
  · have normEmpty := sourceMonicGcd_whole_forces_norm_empty p (model.norm u [])
      (initial ++ [1]) parentCanonical (model.canonical u [])
      (by intro empty; exact parentValid.monic.ne_zero (by rw [empty]; rfl))
      (model.short u []) (not_not.mp properNorm)
    have normZero := model.zero_norm p initial f u [] normEmpty
    have squareZero : poly p u ^ 2 %ₘ poly p (initial ++ [1]) = 0 := by
      simpa only [poly, castCoefficients, fromCoefficients_empty,
        zero_pow (by decide : (2 : Nat) ≠ 0), zero_mul, sub_zero] using normZero
    have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
    have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
      simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one, _root_.mul_one]
        using degree.natDegree_eq
    have reduced := reduced_integer_array_degree p u initial.length uBound
    have polynomialZero := SchoofComponentSplit.reduced_square_zero_implies_zero
      (poly p (initial ++ [1])) (poly p u) parentValid.monic
      (valid_squarefree original (poly p f) _ parentValid originalSquarefree)
      (by rwa [degreeEq]) squareZero
    have empty := (normalizeFieldArray_eq_nil_iff_polynomial_zero p u).mpr polynomialZero
    rw [uCanonical] at empty
    exact False.elim (nonzeroU empty)

private theorem failed_test_details (p : Nat) [Fact (Nat.Prime p)]
    (initial u v : List Int) (norm : SchoofIntegerZeroTest.Coordinate → List Int)
    (cache : SchoofIntegerZeroCache.Cache p initial norm)
    (failed : SchoofIntegerZeroCache.cachedZeroTest p initial norm cache ⟨u, v⟩ = none) :
    ¬ (u = [] ∧ v = []) ∧ sourceMonicGcd p (norm ⟨u, v⟩) (initial ++ [1]) ≠ [1] := by
  rw [SchoofIntegerZeroCache.cachedZeroTest_eq_uncached] at failed
  have nonempty : ¬ (u = [] ∧ v = []) := by
    intro empty
    simp [SchoofIntegerZeroTest.zeroTestWith, empty] at failed
  refine ⟨nonempty, ?_⟩
  intro unit
  simp [SchoofIntegerZeroTest.zeroTestWith, nonempty, unit] at failed

/-- Every actual failed zero test has a source-shaped selection, in both
quadratic and projected linear components. The certified positive cache
cannot create an additional branch or request a split of a unit. -/
theorem selection_of_failed_test (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial u v f : List Int)
    (model : NormModel p initial f) (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : Valid original (poly p f) ⟨poly p (initial ++ [1]), yRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) = initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u) (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length) (vBound : v.length ≤ initial.length)
    (projected : ∀ root, yRoot = some root → v = [])
    (cache : SchoofIntegerZeroCache.Cache p initial (fun value => model.norm value.constant value.timesY))
    (failed : SchoofIntegerZeroCache.cachedZeroTest p initial _ cache ⟨u, v⟩ = none)
    (twoNonzero : (2 : K) ≠ 0) (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF = poly p (initial ++ [1]) * quotientF + 1) :
    Nonempty (Selection p initial u v f (model.norm u v) yRoot) := by
  have details := failed_test_details p initial u v _ cache failed
  cases yRoot with
  | none =>
    apply quadratic_selection_exists p hom original initial u v f model parentValid
      originalSquarefree parentCanonical uCanonical vCanonical uBound vBound _
      details.2 twoNonzero inverseF quotientF cubicCertificate
    simpa only [not_and_or] using details.1
  | some root =>
    have vEmpty := projected root rfl
    subst v
    apply linear_selection_exists p original initial u f model root parentValid
      originalSquarefree parentCanonical uCanonical uBound _ details.2
    intro emptyU
    exact details.1 ⟨emptyU, rfl⟩

end Cryptopals.SchoofSourceSplitSelection
