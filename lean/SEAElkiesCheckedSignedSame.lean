import SEAElkiesSignedSameFirstSplit
import SEAElkiesReachedRootNormalization

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! A checked, cache-threaded signed comparison with a source-shaped
`Except` result. A failed call returns the normalized children selected
at the first visited zero-test operand. -/
namespace Cryptopals.SEAElkiesCheckedSignedSame

open Polynomial SchoofTorsionRing SchoofIntBridge
open SchoofSplitTermination SchoofComponentInvariant
open SchoofSourceSplitSelection SchoofIntegerZeroCache
open SchoofIntegerZeroTest SEAElkiesArrayReification
open SEAElkiesComponentReification SEAElkiesReachedTrajectory
open SEAElkiesReachedRootNormalization
open SEAElkiesSignedSameOperand SEAElkiesSignedSameZeroCall
open SEAElkiesSignedSameFirstSplit
open SEAElkiesFrobeniusOperand SEAElkiesCandidateOperand

private noncomputable abbrev poly (p : Nat) (values : List Int) :
    Polynomial (ZMod p) :=
  fromCoefficients (castCoefficients p values)

private def castSplit {F : Type*} [Field F]
    {f g : Polynomial F} {parent target : RuntimeComponent F}
    (curveEq : f = g) (parentEq : parent = target)
    (children : RuntimeSplit f parent) : RuntimeSplit g target := by
  cases curveEq
  cases parentEq
  exact children

private theorem castSplit_preserved {F : Type*} [Field F]
    {original f g : Polynomial F}
    {parent target : RuntimeComponent F}
    (curveEq : f = g) (parentEq : parent = target)
    (children : RuntimeSplit f parent)
    (preserved : SchoofIntegerSplitInvariant.Preserved original f children) :
    SchoofIntegerSplitInvariant.Preserved original g
      (castSplit curveEq parentEq children) := by
  cases curveEq
  cases parentEq
  exact preserved

private theorem castSplit_roots {F : Type*} [Field F]
    {f g : Polynomial F}
    {parent target : RuntimeComponent F}
    (curveEq : f = g) (parentEq : parent = target)
    (children : RuntimeSplit f parent)
    (left : RootNormalized children.left)
    (right : RootNormalized children.right) :
    RootNormalized (castSplit curveEq parentEq children).left ∧
      RootNormalized (castSplit curveEq parentEq children).right := by
  cases curveEq
  cases parentEq
  exact ⟨left, right⟩

private theorem normalizedSourceParent_eq (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component) :
    normalizeComponent
      (⟨poly p (arrays.initial ++ [1]), component.yRoot⟩ :
        RuntimeComponent (ZMod p)) = component := by
  have parent : (⟨poly p (arrays.initial ++ [1]), component.yRoot⟩ :
      RuntimeComponent (ZMod p)) = component := by
    cases component with
    | mk modulus root =>
        exact congrArg (fun m =>
          (⟨m, root⟩ : RuntimeComponent (ZMod p)))
          arrays.modulusCorrect
  rw [parent]
  exact normalizeComponent_eq_of_rootNormalized component normalized

noncomputable def rebaseNormalizedSplit (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩) :
    RuntimeSplit curve component :=
  castSplit arrays.curveCorrect
    (normalizedSourceParent_eq p curve component normalized arrays)
    (normalizeSplit children)

theorem rebase_preserved (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩)
    (preserved : SchoofIntegerSplitInvariant.Preserved original
      (poly p arrays.curveArray) (normalizeSplit children)) :
    SchoofIntegerSplitInvariant.Preserved original curve
      (rebaseNormalizedSplit p curve component normalized arrays children) :=
  castSplit_preserved arrays.curveCorrect
    (normalizedSourceParent_eq p curve component normalized arrays)
    (normalizeSplit children) preserved

theorem rebase_roots (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (normalized : RootNormalized component)
    (arrays : SourceArrays p curve component)
    (children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩)
    (left : RootNormalized (normalizeSplit children).left)
    (right : RootNormalized (normalizeSplit children).right) :
    RootNormalized
        (rebaseNormalizedSplit p curve component normalized arrays
          children).left ∧
      RootNormalized
        (rebaseNormalizedSplit p curve component normalized arrays
          children).right :=
  castSplit_roots arrays.curveCorrect
    (normalizedSourceParent_eq p curve component normalized arrays)
    (normalizeSplit children) left right

/-- Keep the checked source call, the exact first failed operand, and the
cache snapshot attached to the selected split. The noncomputable choice
only selects among witnesses established by the source split theorem. -/
noncomputable def sourceSplitChoice (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (hom : ZMod p →+* K)
    (original curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (valid : Valid original curve component)
    (arrays : SourceArrays p curve component)
    (model : NormModel p arrays.initial arrays.curveArray)
    (originalSquarefree : Squarefree original)
    (cache : Cache p arrays.initial
      (fun value => model.norm value.constant value.timesY))
    (twoNonzero : (2 : K) ≠ 0)
    (inverseF quotientF : Polynomial (ZMod p))
    (cubicCertificate : poly p arrays.curveArray * inverseF =
      poly p (arrays.initial ++ [1]) * quotientF + 1)
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (failed : Coordinate)
    (returned : cachedSignedSame p component curve arrays model cache
      a python candidate = .error failed) :
    {children : RuntimeSplit (poly p arrays.curveArray)
        ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩ //
      ∃ kind : Kind, ∃ atFailure : Cache p arrays.initial
          (fun value => model.norm value.constant value.timesY),
        failed = canonicalPair p
          (signedValue p component curve a python candidate kind) ∧
        signedSameZeroCall p hom original curve component valid arrays
          model originalSquarefree atFailure twoNonzero inverseF quotientF
          cubicCertificate a python candidate kind = .error children ∧
        SchoofIntegerSplitInvariant.Preserved original
          (poly p arrays.curveArray) (normalizeSplit children) ∧
        RootNormalized (normalizeSplit children).left ∧
        RootNormalized (normalizeSplit children).right} := by
  have existsChoice : ∃ children : RuntimeSplit (poly p arrays.curveArray)
      ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
      ∃ kind : Kind, ∃ atFailure : Cache p arrays.initial
        (fun value => model.norm value.constant value.timesY),
        failed = canonicalPair p
          (signedValue p component curve a python candidate kind) ∧
        signedSameZeroCall p hom original curve component valid arrays
          model originalSquarefree atFailure twoNonzero inverseF quotientF
          cubicCertificate a python candidate kind = .error children ∧
        SchoofIntegerSplitInvariant.Preserved original
          (poly p arrays.curveArray) (normalizeSplit children) ∧
        RootNormalized (normalizeSplit children).left ∧
        RootNormalized (normalizeSplit children).right := by
    obtain ⟨kind, atFailure, children, same, checked, preserved,
        leftRoot, rightRoot⟩ :=
      first_failed_same_call_checked_children p hom original curve
        component valid arrays model originalSquarefree cache twoNonzero
        inverseF quotientF cubicCertificate a python candidate failed
        returned
    exact ⟨children, kind, atFailure, same, checked, preserved,
      leftRoot, rightRoot⟩
  apply Classical.choice
  obtain ⟨children, witnessed⟩ := existsChoice
  exact ⟨⟨children, witnessed⟩⟩

/-- Source-shaped signed comparison for one normalized, valid component.
The cache machine supplies the Boolean on success; the first checked
source failure supplies children at the retry controller's component type. -/
noncomputable def checkedSignedSame (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) :
    Except (RuntimeSplit curve component) Bool :=
  match observed : cachedSignedSame p component curve arrays model cache
      a python candidate with
  | .ok pair => .ok (SchoofIntegerZeroCacheSame.result pair.1)
  | .error failed =>
      .error (rebaseNormalizedSplit p curve component normalized arrays
        (sourceSplitChoice p hom original curve component valid arrays model
          originalSquarefree cache twoNonzero inverseF quotientF
          cubicCertificate a python candidate failed observed).val)

theorem checkedSignedSame_ok_trace (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool) (bit : Bool)
    (returned : checkedSignedSame p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a python candidate = .ok bit) :
    SEAElkiesSourceSamePointTrace.SameTrace component.modulus curve
      (hostFrobenius python component.modulus curve p
        (SEAElkiesLeafTranscript.componentBase component))
      (signedRaw component.modulus curve a
        (SEAElkiesLeafTranscript.componentBase component) candidate)
      bit := by
  unfold checkedSignedSame at returned
  split at returned
  · rename_i pair observed
    obtain ⟨stage, finalCache⟩ := pair
    have equal : SchoofIntegerZeroCacheSame.result stage = bit :=
      Except.ok.inj returned
    subst bit
    exact cachedSignedSame_trace p hom original curve component valid
      arrays model originalSquarefree cache twoNonzero inverseF quotientF
      cubicCertificate a python candidate stage finalCache observed
  · cases returned

/-- A returned retry split is the normalized version of a checked
source call on the first actually failed operand, with the positive-unit
cache as it stood at that call. Both child components retain validity and
normalized roots. -/
theorem checkedSignedSame_error_witness (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool)
    (children : RuntimeSplit curve component)
    (returned : checkedSignedSame p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a python candidate =
        .error children) :
    ∃ failed : Coordinate,
      ∃ raw : RuntimeSplit (poly p arrays.curveArray)
          ⟨poly p (arrays.initial ++ [1]), component.yRoot⟩,
      ∃ kind : Kind,
      ∃ atFailure : Cache p arrays.initial
          (fun value => model.norm value.constant value.timesY),
        cachedSignedSame p component curve arrays model cache
          a python candidate = .error failed ∧
        children = rebaseNormalizedSplit p curve component normalized
          arrays raw ∧
        failed = canonicalPair p
          (signedValue p component curve a python candidate kind) ∧
        signedSameZeroCall p hom original curve component valid arrays
          model originalSquarefree atFailure twoNonzero inverseF quotientF
          cubicCertificate a python candidate kind = .error raw ∧
        SchoofIntegerSplitInvariant.Preserved original curve children ∧
        RootNormalized children.left ∧ RootNormalized children.right := by
  unfold checkedSignedSame at returned
  split at returned
  · cases returned
  · rename_i failed observed
    let witness := sourceSplitChoice p hom original curve component valid
      arrays model originalSquarefree cache twoNonzero inverseF quotientF
      cubicCertificate a python candidate failed observed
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

/-- The split branch exposes exactly the invariant needed by recursive
retry, while `checkedSignedSame_error_witness` retains its source receipt. -/
theorem checkedSignedSame_split_invariant (p : Nat) [Fact (Nat.Prime p)]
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
    (a : ZMod p) (python : Bool) {d : Nat}
    (candidate : Fin d × Bool)
    (children : RuntimeSplit curve component)
    (returned : checkedSignedSame p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero
      inverseF quotientF cubicCertificate a python candidate =
        .error children) :
    SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  obtain ⟨_, _, _, _, _, _, _, _, preserved, left, right⟩ :=
    checkedSignedSame_error_witness p hom original curve component valid
      normalized arrays model originalSquarefree cache twoNonzero inverseF
      quotientF cubicCertificate a python candidate children returned
  exact ⟨preserved, left, right⟩

end Cryptopals.SEAElkiesCheckedSignedSame
