import SEAElkiesSourceZeroCertificate

set_option autoImplicit false

/-! A checked array-level zero test returning an actual `Except` result.
The normal path is the cached source zero test. On failure the existing
source-ordered gcd/sign selection produces the rank-decreasing children;
there is no arbitrary fallback split. -/
namespace Cryptopals.SEAElkiesSourceZeroCall

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofSourceSplitSelection
open SchoofIntegerZeroCache SEAElkiesSourceBranchTrace
open SEAElkiesSourceZeroCertificate

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

noncomputable def sourceZeroCall (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial u v f : List Int)
    (model : NormModel p initial f)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : SchoofComponentInvariant.Valid original (poly p f)
      ⟨poly p (initial ++ [1]), yRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length)
    (projected : ∀ root, yRoot = some root → v = [])
    (cache : Cache p initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF =
      poly p (initial ++ [1]) * quotientF + 1) :
    Except (RuntimeSplit (poly p f)
      ⟨poly p (initial ++ [1]), yRoot⟩) Bool :=
  if failed : cachedZeroTest p initial _ cache ⟨u, v⟩ = none then
    let selection := Classical.choice (selection_of_failed_test
      p hom original initial u v f model yRoot parentValid
      originalSquarefree parentCanonical uCanonical vCanonical
      uBound vBound projected cache failed twoNonzero
      inverseF quotientF cubicCertificate)
    .error (selection.children p initial u v f (model.norm u v)
      yRoot parentCanonical parentValid.monic)
  else
    .ok ((cachedZeroTest p initial _ cache ⟨u, v⟩).getD false)

theorem sourceZeroCall_ok (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial u v f : List Int)
    (model : NormModel p initial f)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : SchoofComponentInvariant.Valid original (poly p f)
      ⟨poly p (initial ++ [1]), yRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length)
    (projected : ∀ root, yRoot = some root → v = [])
    (cache : Cache p initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF =
      poly p (initial ++ [1]) * quotientF + 1)
    (bit : Bool)
    (returned : sourceZeroCall p hom original initial u v f model yRoot
      parentValid originalSquarefree parentCanonical uCanonical vCanonical
      uBound vBound projected cache twoNonzero inverseF quotientF
      cubicCertificate = .ok bit) :
    ValueDecision (poly p (initial ++ [1])) (poly p f)
      ⟨poly p u, poly p v⟩ bit := by
  have positive : 0 < initial.length := by
    have h := parentValid.positive
    have degree := normalized_modulus_isMonicOfDegree p initial 1 1 (by simp)
    have degreeEq : (poly p (initial ++ [1])).natDegree = initial.length := by
      simpa only [normalized_polynomial_is_scaled, Int.cast_one, map_one,
        _root_.mul_one] using degree.natDegree_eq
    simpa [degreeEq] using h
  cases result : cachedZeroTest p initial _ cache ⟨u, v⟩ with
  | none =>
      have call : sourceZeroCall p hom original initial u v f model yRoot
          parentValid originalSquarefree parentCanonical uCanonical vCanonical
          uBound vBound projected cache twoNonzero inverseF quotientF
          cubicCertificate = .error ((Classical.choice
            (selection_of_failed_test p hom original initial u v f model yRoot
              parentValid originalSquarefree parentCanonical uCanonical
              vCanonical uBound vBound projected cache result twoNonzero
              inverseF quotientF cubicCertificate)).children
                p initial u v f (model.norm u v) yRoot parentCanonical
                parentValid.monic) := by
        simp [sourceZeroCall, result]
      rw [call] at returned
      cases returned
  | some observed =>
      have same : observed = bit := by
        simpa [sourceZeroCall, result] using returned
      subst observed
      exact cached_zero_result_decision p initial u v f model cache
        positive parentCanonical uCanonical vCanonical bit result

theorem sourceZeroCall_error (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K] (hom : ZMod p →+* K)
    (original : Polynomial (ZMod p)) (initial u v f : List Int)
    (model : NormModel p initial f)
    (yRoot : Option (Polynomial (ZMod p)))
    (parentValid : SchoofComponentInvariant.Valid original (poly p f)
      ⟨poly p (initial ++ [1]), yRoot⟩)
    (originalSquarefree : Squarefree original)
    (parentCanonical : normalizeFieldArray p (initial ++ [1]) =
      initial ++ [1])
    (uCanonical : normalizeFieldArray p u = u)
    (vCanonical : normalizeFieldArray p v = v)
    (uBound : u.length ≤ initial.length)
    (vBound : v.length ≤ initial.length)
    (projected : ∀ root, yRoot = some root → v = [])
    (cache : Cache p initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p f * inverseF =
      poly p (initial ++ [1]) * quotientF + 1)
    (children : RuntimeSplit (poly p f)
      ⟨poly p (initial ++ [1]), yRoot⟩)
    (returned : sourceZeroCall p hom original initial u v f model yRoot
      parentValid originalSquarefree parentCanonical uCanonical vCanonical
      uBound vBound projected cache twoNonzero inverseF quotientF
      cubicCertificate = .error children) :
    ∃ selection : Selection p initial u v f (model.norm u v) yRoot,
      selection.children p initial u v f (model.norm u v) yRoot
        parentCanonical parentValid.monic = children ∧
      SchoofIntegerSplitInvariant.Preserved original (poly p f) children := by
  cases result : cachedZeroTest p initial _ cache ⟨u, v⟩ with
  | some bit =>
      simp [sourceZeroCall, result] at returned
  | none =>
      let selection := Classical.choice (selection_of_failed_test
        p hom original initial u v f model yRoot parentValid
        originalSquarefree parentCanonical uCanonical vCanonical
        uBound vBound projected cache result twoNonzero
        inverseF quotientF cubicCertificate)
      have preserved := selection.preserved p original initial u v f
        (model.norm u v) yRoot parentCanonical parentValid
      have equal :
          (Except.error (selection.children p initial u v f
            (model.norm u v) yRoot parentCanonical parentValid.monic) :
            Except (RuntimeSplit (poly p f)
              ⟨poly p (initial ++ [1]), yRoot⟩) Bool) =
            .error children := by
        simpa [sourceZeroCall, result, selection] using returned
      have same := Except.error.inj equal
      refine ⟨selection, same, ?_⟩
      rw [← same]
      exact preserved

end Cryptopals.SEAElkiesSourceZeroCall
