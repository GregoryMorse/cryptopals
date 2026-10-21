import SEAElkiesProjectedArrays
import SEAElkiesFrobeniusOperand
import SEAElkiesCandidateOperand

set_option autoImplicit false

/-! The four source same-point operands remain in the substituted
polynomial subring on signed linear torsion components, for both host
Frobenius implementations. Thus their canonical times-y arrays are empty. -/
namespace Cryptopals.SEAElkiesSignedSameProjected

open Polynomial SchoofTorsionRing SchoofPairProjective
open SchoofSplitTermination SEAElkiesLeafTranscript
open SEAElkiesProjectedPairs SEAElkiesProjectedArrays
open SEAElkiesArrayReification
open SEAElkiesFrobeniusOperand SEAElkiesCandidateOperand
open SEAElkiesIncrementalBaseChange

theorem projected_pairPower {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (value : Pair F[X]) (exponent : Nat)
    (projected : ProjectedPair value) :
    ProjectedPair (pairPower psi f value exponent) := by
  exact SchoofSourceBinaryPower.loop_valid (quotientMul psi f)
    ProjectedPair
    (fun left right hleft hright =>
      projected_qmul psi f left right hleft hright)
    exponent one value projected_one projected

theorem projected_pythonFrobenius {F : Type*} [Field F]
    [DecidableEq F] (psi f : F[X]) (p : Nat)
    (base : RawPoint (K := F))
    (projected : ProjectedPoint base) :
    ProjectedPoint (pythonFrobenius psi f p base) := by
  exact ⟨projected_constant _,
    projected_qmul psi f base.y _ projected.2.1
      (projected_constant _), projected_one⟩

theorem projected_csharpFrobenius {F : Type*} [Field F]
    [DecidableEq F] (psi f : F[X]) (p : Nat)
    (base : RawPoint (K := F))
    (projected : ProjectedPoint base) :
    ProjectedPoint (csharpFrobenius psi f p base) := by
  exact ⟨projected_pairPower psi f base.x p projected.1,
    projected_pairPower psi f base.y p projected.2.1,
    projected_one⟩

theorem projected_hostFrobenius {F : Type*} [Field F]
    [DecidableEq F] (python : Bool) (psi f : F[X]) (p : Nat)
    (base : RawPoint (K := F))
    (projected : ProjectedPoint base) :
    ProjectedPoint (hostFrobenius python psi f p base) := by
  cases python with
  | false => exact projected_csharpFrobenius psi f p base projected
  | true => exact projected_pythonFrobenius psi f p base projected

theorem projected_negRaw {F : Type*} [Field F] [DecidableEq F]
    (point : RawPoint (K := F)) (projected : ProjectedPoint point) :
    ProjectedPoint (negRaw point) := by
  exact ⟨projected.1, projected_qneg point.y projected.2.1,
    projected.2.2⟩

theorem projected_signedRaw {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (base : RawPoint (K := F))
    {d : Nat} (candidate : Fin d × Bool)
    (projected : ProjectedPoint base) :
    ProjectedPoint (signedRaw psi f a base candidate) := by
  have current := projected_qincrement psi f a base projected
    candidate.1.val
  by_cases sign : candidate.2
  · simpa [signedRaw, sign] using current
  · simpa [signedRaw, sign] using projected_negRaw _ current

theorem projected_qsameCrossX {F : Type*} [Field F]
    [DecidableEq F] (psi f : F[X])
    (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) :
    ProjectedPair (qsameCrossX psi f left right) := by
  apply projected_qsub psi
  · exact projected_qmul psi f _ _ leftProjected.1
      (projected_qmul psi f _ _ rightProjected.2.2 rightProjected.2.2)
  · exact projected_qmul psi f _ _ rightProjected.1
      (projected_qmul psi f _ _ leftProjected.2.2 leftProjected.2.2)

theorem projected_qsameCrossY {F : Type*} [Field F]
    [DecidableEq F] (psi f : F[X])
    (left right : RawPoint (K := F))
    (leftProjected : ProjectedPoint left)
    (rightProjected : ProjectedPoint right) :
    ProjectedPair (qsameCrossY psi f left right) := by
  apply projected_qsub psi
  · exact projected_qmul psi f _ _ leftProjected.2.1
      (projected_qmul psi f _ _ rightProjected.2.2
        (projected_qmul psi f _ _ rightProjected.2.2 rightProjected.2.2))
  · exact projected_qmul psi f _ _ rightProjected.2.1
      (projected_qmul psi f _ _ leftProjected.2.2
        (projected_qmul psi f _ _ leftProjected.2.2 leftProjected.2.2))

theorem signed_same_projected_arrays (p : Nat) [Fact (Nat.Prime p)]
    (component : RuntimeComponent (ZMod p))
    (root : (ZMod p)[X]) (selected : component.yRoot = some root)
    (curve : (ZMod p)[X]) (a : ZMod p) (python : Bool)
    {d : Nat} (candidate : Fin d × Bool) :
    let left := hostFrobenius python component.modulus curve p
      (componentBase component)
    let right := signedRaw component.modulus curve a
      (componentBase component) candidate
    (canonicalPair p left.z).timesY = [] ∧
      (canonicalPair p right.z).timesY = [] ∧
      (canonicalPair p (qsameCrossX component.modulus curve left right)).timesY = [] ∧
      (canonicalPair p (qsameCrossY component.modulus curve left right)).timesY = [] := by
  let base := componentBase component
  have baseProjected : ProjectedPoint base := by
    simpa [base, componentBase, selected] using projected_qlinearBase root
  have leftProjected := projected_hostFrobenius python
    component.modulus curve p base baseProjected
  have rightProjected := projected_signedRaw component.modulus
    curve a base candidate baseProjected
  exact ⟨projectedPair_array_timesY_empty p _ leftProjected.2.2,
    projectedPair_array_timesY_empty p _ rightProjected.2.2,
    projectedPair_array_timesY_empty p _
      (projected_qsameCrossX component.modulus curve _ _
        leftProjected rightProjected),
    projectedPair_array_timesY_empty p _
      (projected_qsameCrossY component.modulus curve _ _
        leftProjected rightProjected)⟩

end Cryptopals.SEAElkiesSignedSameProjected
