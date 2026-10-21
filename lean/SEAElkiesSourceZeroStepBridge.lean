import SEAElkiesSourceZeroCall
import SchoofIntegerZeroCacheRun

set_option autoImplicit false

/-! A failed cache-threaded zero test enters the source's checked
component split, rather than an unrelated abstract exception. The
snapshot is the valid cache at the first failed call. -/
namespace Cryptopals.SEAElkiesSourceZeroStepBridge

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofSourceSplitSelection
open SchoofIntegerZeroTest SchoofIntegerZeroCache
open SchoofIntegerZeroCacheRun SEAElkiesSourceZeroCall

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

theorem failed_step_enters_checked_split (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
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
    (failed : step p initial
      (fun value => model.norm value.constant value.timesY)
      cache ⟨u, v⟩ = .error ⟨u, v⟩) :
    ∃ children : RuntimeSplit (poly p f)
        ⟨poly p (initial ++ [1]), yRoot⟩,
      sourceZeroCall p hom original initial u v f model yRoot
        parentValid originalSquarefree parentCanonical uCanonical
        vCanonical uBound vBound projected cache twoNonzero
        inverseF quotientF cubicCertificate = .error children ∧
      SchoofIntegerSplitInvariant.Preserved original (poly p f)
        children := by
  have none := step_error_cached_none p initial
    (fun value => model.norm value.constant value.timesY)
    cache ⟨u, v⟩ ⟨u, v⟩ failed
  let selection := Classical.choice (selection_of_failed_test
    p hom original initial u v f model yRoot parentValid
    originalSquarefree parentCanonical uCanonical vCanonical
    uBound vBound projected cache none twoNonzero
    inverseF quotientF cubicCertificate)
  let children := selection.children p initial u v f
    (model.norm u v) yRoot parentCanonical parentValid.monic
  have returned : sourceZeroCall p hom original initial u v f
      model yRoot parentValid originalSquarefree parentCanonical
      uCanonical vCanonical uBound vBound projected cache twoNonzero
      inverseF quotientF cubicCertificate = .error children := by
    simp [sourceZeroCall, none, children, selection]
  obtain ⟨_, _, preserved⟩ := sourceZeroCall_error p hom original
    initial u v f model yRoot parentValid originalSquarefree
    parentCanonical uCanonical vCanonical uBound vBound projected
    cache twoNonzero inverseF quotientF cubicCertificate children
    returned
  exact ⟨children, returned, preserved⟩

end Cryptopals.SEAElkiesSourceZeroStepBridge
