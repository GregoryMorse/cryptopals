import SEAElkiesReachedZeroOperands
import SEAElkiesCandidateOperand

set_option autoImplicit false

/-! The actual SEA comparison trajectory carries a reduced infinity
coordinate. The two cross differences are reduced independently by their
quotient arithmetic constructors. -/
namespace Cryptopals.SEAElkiesReachedTrajectory

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SEAElkiesIncrementalBaseChange
open SEAElkiesCandidateOperand SEAElkiesFrobeniusOperand
open SEAElkiesLeafTranscript SEAElkiesLinearBaseChange
open SEAElkiesReachedZeroOperands

theorem reducedZ_componentBase {F : Type*} [Field F] [DecidableEq F]
    (component : RuntimeComponent F)
    (monic : component.modulus.Monic)
    (positive : 0 < component.modulus.natDegree) :
    ReducedZ component.modulus (componentBase component) := by
  cases selected : component.yRoot with
  | none =>
      simpa [componentBase, selected, qaffineBase, ReducedZ] using
        reducedPair_one component.modulus monic positive
  | some root =>
      simpa [componentBase, selected, qlinearBase, ReducedZ] using
        reducedPair_one component.modulus monic positive

/-- The concrete hosts reduce each signed root modulo its child modulus
    before exposing it as the component's affine y coordinate. -/
def RootNormalized {F : Type*} [Field F]
    (component : RuntimeComponent F) : Prop :=
  ∀ root : F[X], component.yRoot = some root →
    root %ₘ component.modulus = root

theorem reducedY_componentBase {F : Type*} [Field F] [DecidableEq F]
    (component : RuntimeComponent F)
    (monic : component.modulus.Monic)
    (positive : 0 < component.modulus.natDegree)
    (rootNormalized : RootNormalized component) :
    ReducedY component.modulus (componentBase component) := by
  cases selected : component.yRoot with
  | none =>
      simpa [componentBase, selected, qaffineBase, ReducedY] using
        reducedPair_ySymbol component.modulus monic positive
  | some root =>
      apply Pair.ext
      · simpa [ReducedY, ReducedPair, componentBase, selected,
          qlinearBase, reducePair, reduce, SchoofTorsionRing.constant] using
          rootNormalized root selected
      · simp [componentBase, selected,
          qlinearBase, reducePair, reduce, SchoofTorsionRing.constant]

theorem reducedZ_qincrement {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (a : F)
    (base : RawPoint (K := F))
    (baseReduced : ReducedZ psi base) (steps : Nat) :
    ReducedZ psi (qincrement psi f a base steps) := by
  induction steps with
  | zero => simpa [qincrement] using baseReduced
  | succ steps ih =>
      simpa [qincrement] using
        reducedZ_qaddHost psi f monic a
          (qincrement psi f a base steps) base ih baseReduced

theorem reducedY_qincrement {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) (a : F)
    (base : RawPoint (K := F))
    (baseReduced : ReducedY psi base) (steps : Nat) :
    ReducedY psi (qincrement psi f a base steps) := by
  induction steps with
  | zero => simpa [qincrement] using baseReduced
  | succ steps ih =>
      simpa [qincrement] using
        reducedY_qaddHost psi f monic positive a
          (qincrement psi f a base steps) base ih baseReduced

theorem reached_add_operands_reduced
    {F : Type*} [Field F] [DecidableEq F]
    (component : RuntimeComponent F)
    (monic : component.modulus.Monic)
    (positive : 0 < component.modulus.natDegree)
    (rootNormalized : RootNormalized component)
    (f : F[X]) (a : F) (steps : Nat) :
    let left := qincrement component.modulus f a
      (componentBase component) steps
    let right := componentBase component
    ReducedPair component.modulus left.z ∧
      ReducedPair component.modulus right.z ∧
      ReducedPair component.modulus
        (qcrossX component.modulus f left right) ∧
      ReducedPair component.modulus
        (qcrossY component.modulus f left right) ∧
      ReducedPair component.modulus left.y := by
  dsimp
  refine ⟨reducedZ_qincrement component.modulus f monic a
      (componentBase component)
      (reducedZ_componentBase component monic positive) steps,
    reducedZ_componentBase component monic positive,
    reducedPair_qsub component.modulus monic _ _,
    reducedPair_qsub component.modulus monic _ _,
    reducedY_qincrement component.modulus f monic positive a
      (componentBase component)
      (reducedY_componentBase component monic positive rootNormalized)
      steps⟩

theorem reducedZ_negRaw {F : Type*} [Field F] [DecidableEq F]
    (psi : F[X]) (point : RawPoint (K := F))
    (reduced : ReducedZ psi point) :
    ReducedZ psi (negRaw point) := by
  simpa [ReducedZ, negRaw] using reduced

theorem reducedZ_signedRaw {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (monic : psi.Monic) (a : F)
    (base : RawPoint (K := F))
    (baseReduced : ReducedZ psi base)
    {d : Nat} (candidate : Fin d × Bool) :
    ReducedZ psi (signedRaw psi f a base candidate) := by
  have current := reducedZ_qincrement psi f monic a base
    baseReduced candidate.1.val
  by_cases sign : candidate.2
  · simpa [signedRaw, sign] using current
  · simpa [signedRaw, sign] using
      reducedZ_negRaw psi (qincrement psi f a base candidate.1.val) current

theorem reducedZ_hostFrobenius {F : Type*} [Field F] [DecidableEq F]
    (python : Bool) (psi f : F[X]) (monic : psi.Monic)
    (positive : 0 < psi.natDegree) (p : Nat)
    (base : RawPoint (K := F)) :
    ReducedZ psi (hostFrobenius python psi f p base) := by
  cases python with
  | false =>
      simpa [hostFrobenius, csharpFrobenius, ReducedZ] using
        reducedPair_one psi monic positive
  | true =>
      simpa [hostFrobenius, pythonFrobenius, ReducedZ] using
        reducedPair_one psi monic positive

theorem reached_signed_same_operands_reduced
    {F : Type*} [Field F] [DecidableEq F]
    (component : RuntimeComponent F)
    (monic : component.modulus.Monic)
    (positive : 0 < component.modulus.natDegree)
    (f : F[X]) (a : F) (p : Nat) (python : Bool)
    {d : Nat} (candidate : Fin d × Bool) :
    let left := hostFrobenius python component.modulus f p
      (componentBase component)
    let right := signedRaw component.modulus f a
      (componentBase component) candidate
    ReducedPair component.modulus left.z ∧
      ReducedPair component.modulus right.z ∧
      ReducedPair component.modulus
        (qsameCrossX component.modulus f left right) ∧
      ReducedPair component.modulus
        (qsameCrossY component.modulus f left right) := by
  dsimp
  refine ⟨reducedZ_hostFrobenius python component.modulus f
      monic positive p (componentBase component),
    reducedZ_signedRaw component.modulus f monic a
      (componentBase component)
      (reducedZ_componentBase component monic positive) candidate,
    reducedPair_qsameCrossX component.modulus f monic _ _,
    reducedPair_qsameCrossY component.modulus f monic _ _⟩

end Cryptopals.SEAElkiesReachedTrajectory
