import SEAElkiesReachedAddFirstSplit
import SEAElkiesCheckedSignedSame

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! The `current := current + point` callback in the signed Elkies scan.
Its cache-threaded zero-test schedule either finishes or returns the
first source-checked split, rebased to the retry controller's component. -/
namespace Cryptopals.SEAElkiesCheckedAdvance

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroTest SEAElkiesArrayReification
open SEAElkiesComponentReification SEAElkiesReachedTrajectory
open SEAElkiesReachedRootNormalization
open SEAElkiesReachedAddOperand SEAElkiesReachedAddZeroCall
open SEAElkiesReachedAddCacheFlow SEAElkiesReachedAddFirstSplit
open SEAElkiesCheckedSignedSame

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

noncomputable def sourceSplitChoice (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) (failed : Coordinate)
    (returned : cachedAdd p component curve arrays model cache a steps =
      .error failed) :
    {children : RuntimeSplit (poly p arrays.curveArray)
        ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩ //
      ∃ kind : Kind, ∃ atFailure : Cache p arrays.initial
          (fun value => model.norm value.constant value.timesY),
        failed = reachedCoordinate p component curve a steps kind ∧
        reachedAddZeroCall p hom original curve component valid normalized
          arrays model originalSquarefree atFailure twoNonzero inverseF
          quotientF cubicCertificate a steps kind = .error children ∧
        SchoofIntegerSplitInvariant.Preserved original
          (poly p arrays.curveArray) (normalizeSplit children) ∧
        RootNormalized (normalizeSplit children).left ∧
        RootNormalized (normalizeSplit children).right} := by
  have existsChoice : ∃ children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
      ∃ kind : Kind, ∃ atFailure : Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY),
        failed = reachedCoordinate p component curve a steps kind ∧
        reachedAddZeroCall p hom original curve component valid normalized
          arrays model originalSquarefree atFailure twoNonzero inverseF
          quotientF cubicCertificate a steps kind = .error children ∧
        SchoofIntegerSplitInvariant.Preserved original
          (poly p arrays.curveArray) (normalizeSplit children) ∧
        RootNormalized (normalizeSplit children).left ∧
        RootNormalized (normalizeSplit children).right := by
    obtain ⟨kind, atFailure, children, same, checked, preserved,
        leftRoot, rightRoot⟩ :=
      first_failed_add_call_checked_children p hom original curve
        component valid normalized arrays model originalSquarefree cache
        twoNonzero inverseF quotientF cubicCertificate a steps failed
        returned
    exact ⟨children, kind, atFailure, same, checked, preserved,
      leftRoot, rightRoot⟩
  apply Classical.choice
  obtain ⟨children, witnessed⟩ := existsChoice
  exact ⟨⟨children, witnessed⟩⟩

noncomputable def checkedAdvance (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat) :
    Except (RuntimeSplit curve component) Unit :=
  match observed : cachedAdd p component curve arrays model cache a steps with
  | .ok _ => .ok ()
  | .error failed =>
      .error (rebaseNormalizedSplit p curve component normalized arrays
        (sourceSplitChoice p hom original curve component valid normalized
          arrays model originalSquarefree cache twoNonzero inverseF
          quotientF cubicCertificate a steps failed observed).val)

theorem checkedAdvance_ok_source (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat)
    (returned : checkedAdvance p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a steps = .ok ()) :
    ∃ stage : SchoofIntegerZeroCacheAdd.Stage,
      ∃ finalCache : Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY),
        cachedAdd p component curve arrays model cache a steps =
          .ok (stage, finalCache) := by
  unfold checkedAdvance at returned
  split at returned
  · rename_i pair observed
    obtain ⟨stage, finalCache⟩ := pair
    exact ⟨stage, finalCache, observed⟩
  · cases returned

theorem checkedAdvance_error_witness (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat)
    (children : RuntimeSplit curve component)
    (returned : checkedAdvance p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a steps = .error children) :
    ∃ failed : Coordinate,
      ∃ raw : RuntimeSplit (poly p arrays.curveArray)
          ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
      ∃ kind : Kind,
      ∃ atFailure : Cache p arrays.initial
          (fun value => model.norm value.constant value.timesY),
        cachedAdd p component curve arrays model cache a steps =
          .error failed ∧
        children = rebaseNormalizedSplit p curve component normalized
          arrays raw ∧
        failed = reachedCoordinate p component curve a steps kind ∧
        reachedAddZeroCall p hom original curve component valid normalized
          arrays model originalSquarefree atFailure twoNonzero inverseF
          quotientF cubicCertificate a steps kind = .error raw ∧
        SchoofIntegerSplitInvariant.Preserved original curve children ∧
        RootNormalized children.left ∧ RootNormalized children.right := by
  unfold checkedAdvance at returned
  split at returned
  · cases returned
  · rename_i failed observed
    let witness := sourceSplitChoice p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero inverseF
      quotientF cubicCertificate a steps failed observed
    obtain ⟨kind, atFailure, same, checked, preserved,
        leftRoot, rightRoot⟩ := witness.property
    have equal : rebaseNormalizedSplit p curve component normalized arrays
        witness.val = children := Except.error.inj returned
    have preservedChildren := rebase_preserved p original curve component
      normalized arrays witness.val preserved
    have normalizedChildren := rebase_roots p curve component normalized
      arrays witness.val leftRoot rightRoot
    refine ⟨failed, witness.val, kind, atFailure, observed,
      equal.symm, same, checked, ?_, ?_, ?_⟩
    · rw [← equal]
      exact preservedChildren
    · rw [← equal]
      exact normalizedChildren.1
    · rw [← equal]
      exact normalizedChildren.2

theorem checkedAdvance_split_invariant (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (steps : Nat)
    (children : RuntimeSplit curve component)
    (returned : checkedAdvance p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a steps = .error children) :
    SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  obtain ⟨_, _, _, _, _, _, _, _, preserved, left, right⟩ :=
    checkedAdvance_error_witness p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero inverseF
      quotientF cubicCertificate a steps children returned
  exact ⟨preserved, left, right⟩

end Cryptopals.SEAElkiesCheckedAdvance
