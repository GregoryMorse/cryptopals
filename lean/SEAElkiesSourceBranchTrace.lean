import SEAElkiesLeafTranscript

set_option autoImplicit false

/-! The five exits of the hosts' Jacobian adder, with exactly the zero
tests reached on each path. A nonzero decision carries the norm Bézout
identity checked by the host's polynomial inverse routine. -/
namespace Cryptopals.SEAElkiesSourceBranchTrace

open Polynomial SchoofPairProjective
open SchoofTorsionRing (Pair fromCoefficients multiplyCoefficientLists
  addCoefficientLists)
open SchoofSplitTermination SEAElkiesIncrementalBaseChange
open SEAElkiesLinearBaseChange SEAElkiesLeafTranscript
open SEAElkiesQuotientKernelCheck
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine
open SchoofTorsionRing (cubic)

inductive ValueDecision
    {F : Type*} [Field F]
    (psi f : F[X]) (value : Pair F[X]) : Bool → Prop where
  | isZero (equal : value = SchoofTorsionRing.zero) :
      ValueDecision psi f value true
  | isUnit (nonzero : value ≠ SchoofTorsionRing.zero)
      (inverse quotient : F[X])
      (certificate :
        (value.constant ^ 2 - value.timesY ^ 2 * f) * inverse =
          psi * quotient + 1) :
      ValueDecision psi f value false

theorem ValueDecision.checked
    {F : Type*} [Field F] {psi f : F[X]} {value : Pair F[X]}
    {result : Bool} (decision : ValueDecision psi f value result) :
    CheckedValue psi f value := by
  cases decision with
  | isZero equal => exact Or.inl equal
  | isUnit _ inverse quotient certificate =>
      exact Or.inr ⟨inverse, quotient, certificate⟩

theorem ValueDecision.true_eq
    {F : Type*} [Field F] {psi f : F[X]} {value : Pair F[X]}
    (decision : ValueDecision psi f value true) :
    value = SchoofTorsionRing.zero := by
  cases decision with
  | isZero equal => exact equal

theorem ValueDecision.false_ne
    {F : Type*} [Field F] {psi f : F[X]} {value : Pair F[X]}
    (decision : ValueDecision psi f value false) :
    value ≠ SchoofTorsionRing.zero := by
  cases decision with
  | isUnit nonzero _ _ _ => exact nonzero

theorem ValueDecision.unit_of_array_inverse
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (value : Pair F[X])
    (nonzero : value ≠ SchoofTorsionRing.zero)
    (modulusLow reducedNorm inverse quotient : List F)
    (modulusMeaning : fromCoefficients modulusLow = psi)
    (normMeaning : fromCoefficients reducedNorm =
      (value.constant ^ 2 - value.timesY ^ 2 * f) %ₘ psi)
    (certificate : multiplyCoefficientLists reducedNorm inverse =
      addCoefficientLists
        (multiplyCoefficientLists modulusLow quotient) [1]) :
    ValueDecision psi f value false := by
  rcases checkedValue_of_array_norm_inverse psi f value
      modulusLow reducedNorm inverse quotient modulusMeaning
      normMeaning certificate with equal | ⟨witness, other, identity⟩
  · exact (nonzero equal).elim
  · exact ValueDecision.isUnit nonzero witness other identity

inductive AddTrace
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (left right : RawPoint (K := F)) : Prop where
  | leftInfinity
      (leftZ : ValueDecision psi f left.z true) : AddTrace psi f left right
  | rightInfinity
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z true) :
      AddTrace psi f left right
  | distinct
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z false)
      (crossX : ValueDecision psi f (qcrossX psi f left right) false) :
      AddTrace psi f left right
  | opposite
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z false)
      (crossX : ValueDecision psi f (qcrossX psi f left right) true)
      (crossY : ValueDecision psi f (qcrossY psi f left right) false) :
      AddTrace psi f left right
  | doubling
      (leftZ : ValueDecision psi f left.z false)
      (rightZ : ValueDecision psi f right.z false)
      (crossX : ValueDecision psi f (qcrossX psi f left right) true)
      (crossY : ValueDecision psi f (qcrossY psi f left right) true)
      (leftYResult : Bool)
      (leftY : ValueDecision psi f left.y leftYResult) :
      AddTrace psi f left right

theorem AddTrace.visited
    {F : Type*} [Field F] [DecidableEq F]
    {psi f : F[X]} {left right : RawPoint (K := F)}
    (trace : AddTrace psi f left right) :
    VisitedAdd psi f left right := by
  cases trace with
  | leftInfinity leftZ =>
      refine ⟨leftZ.checked, ?_, ?_, ?_, ?_⟩
      all_goals intro nonzero
      all_goals exact (nonzero leftZ.true_eq).elim
  | rightInfinity leftZ rightZ =>
      refine ⟨leftZ.checked, (fun _ => rightZ.checked), ?_, ?_, ?_⟩
      all_goals intro _ nonzero
      all_goals exact (nonzero rightZ.true_eq).elim
  | distinct leftZ rightZ crossX =>
      refine ⟨leftZ.checked, (fun _ => rightZ.checked),
        (fun _ _ => crossX.checked), ?_, ?_⟩
      all_goals intro _ _ equal
      all_goals exact (crossX.false_ne equal).elim
  | opposite leftZ rightZ crossX crossY =>
      refine ⟨leftZ.checked, (fun _ => rightZ.checked),
        (fun _ _ => crossX.checked),
        (fun _ _ _ => crossY.checked), ?_⟩
      intro _ _ _ equal
      exact (crossY.false_ne equal).elim
  | doubling leftZ rightZ crossX crossY _ leftY =>
      exact ⟨leftZ.checked, (fun _ => rightZ.checked),
        (fun _ _ => crossX.checked),
        (fun _ _ _ => crossY.checked),
        (fun _ _ _ _ => leftY.checked)⟩

def SourceLeafTranscript
    {F : Type*} [Field F] [DecidableEq F]
    (a b : F) (component : RuntimeComponent F)
    (d : Nat) (lowerDescending : List F) : Prop :=
  (∀ steps : Nat, steps + 1 < d →
    AddTrace component.modulus (cubic a b)
      (qincrement component.modulus (cubic a b) a
        (componentBase component) steps)
      (componentBase component)) ∧
  (∀ i : Fin d,
    let point := qincrement component.modulus (cubic a b) a
      (componentBase component) i.val
    (quotientKernelAt component.modulus (cubic a b)
      point.x point.z 1 lowerDescending).2 = SchoofTorsionRing.zero)

theorem SourceLeafTranscript.toLeaf
    {F : Type*} [Field F] [DecidableEq F]
    {a b : F} {component : RuntimeComponent F}
    {d : Nat} {lowerDescending : List F}
    (receipt : SourceLeafTranscript a b component d lowerDescending) :
    LeafTranscript a b component d lowerDescending := by
  exact ⟨fun steps bound => (receipt.1 steps bound).visited, receipt.2⟩

theorem accepted_source_branch_transcripts_identify_cyclic_kernel
    {F : Type} {E : Type} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E] [IsAlgClosed E]
    (hom : F →+* E) (a b : F)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : F[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (lowerDescending : List F)
    (encoding : fromCoefficients
      (lowerDescending.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve a b).preΨ
        ((2 * d + 1 : Nat) : Int))
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt (cubic a b) component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SourceLeafTranscript a b component d lowerDescending)
    (residue : Nat)
    (returned : retryTrace (cubic a b) attempt
      ⟨kernel, none⟩ = some residue) :
    ∃ P : (shortCurve (hom a) (hom b)).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel.map hom = cyclicKernel Point.xCoord P d := by
  apply accepted_finite_transcripts_identify_cyclic_kernel
    hom a b twoNonzero d positive prime kernel monic degree
      lowerDescending encoding divides attempt
  · intro component leafResidue leafResult
    exact (leafTranscript component leafResidue leafResult).toLeaf
  · exact returned

end Cryptopals.SEAElkiesSourceBranchTrace
