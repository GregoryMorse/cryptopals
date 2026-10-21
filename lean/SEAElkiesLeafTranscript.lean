import SEAElkiesRetryAcceptance

set_option autoImplicit false

/-! A successful Elkies leaf can be represented by finite, base-field
checks: one visited-branch receipt for each reached addition and one
quotient-kernel zero for each visited multiple. This transcript is
independent of the algebraic-closure point used in the soundness proof. -/
namespace Cryptopals.SEAElkiesLeafTranscript

open Polynomial SchoofPairProjective SchoofSplitTermination
open SEAElkiesBaseFieldAcceptance SEAElkiesIncrementalBaseChange
open SEAElkiesLinearBaseChange SEAElkiesQuotientKernelCheck
open SEAElkiesRetryAcceptance SEAElkiesCyclicKernel
open QuadraticTwistCount WeierstrassCurve.Affine
open SchoofTorsionRing (cubic zero)

noncomputable def componentBase
    {F : Type*} [Field F] (component : RuntimeComponent F) :
    RawPoint (K := F) :=
  match component.yRoot with
  | none => qaffineBase
  | some yRoot => qlinearBase yRoot

def LeafTranscript
    {F : Type*} [Field F] [DecidableEq F]
    (a b : F) (component : RuntimeComponent F)
    (d : Nat) (lowerDescending : List F) : Prop :=
  (∀ steps : Nat, steps + 1 < d →
    VisitedAdd component.modulus (cubic a b)
      (qincrement component.modulus (cubic a b) a
        (componentBase component) steps)
      (componentBase component)) ∧
  (∀ i : Fin d,
    let point := qincrement component.modulus (cubic a b) a
      (componentBase component) i.val
    (quotientKernelAt component.modulus (cubic a b)
      point.x point.z 1 lowerDescending).2 = zero)

theorem visited_incremental_of_adds
    {F : Type*} [Field F] [DecidableEq F]
    (psi f : F[X]) (a : F) (base : RawPoint (K := F))
    (d : Nat)
    (adds : ∀ steps : Nat, steps + 1 < d →
      VisitedAdd psi f (qincrement psi f a base steps) base)
    (steps : Nat) (bound : steps < d) :
    VisitedIncremental psi f a base steps := by
  induction steps using Nat.strong_induction_on with
  | h steps ih =>
      cases steps with
      | zero => trivial
      | succ previous =>
          exact ⟨ih previous (by omega) (by omega),
            adds previous (by omega)⟩

theorem visits_of_leaf_transcript
    {F E : Type*} [Field F] [Field E] [DecidableEq F]
    (hom : F →+* E) (a b : F)
    (component : RuntimeComponent F)
    (d : Nat) (lowerDescending : List F)
    (receipt : LeafTranscript a b component d lowerDescending)
    (x y : E)
    (compatible : component.compatibleOver hom (cubic a b) x y) :
    IncrementalVisits hom a b lowerDescending d x y := by
  intro i
  refine ⟨component.modulus, compatible.1, ?_⟩
  have visited : VisitedIncremental component.modulus (cubic a b) a
      (componentBase component) i.val :=
    visited_incremental_of_adds component.modulus (cubic a b) a
      (componentBase component) d receipt.1 i.val i.isLt
  cases selected : component.yRoot with
  | none =>
      left
      have base : componentBase component = qaffineBase := by
        simp [componentBase, selected]
      rw [base] at visited
      have zeroAt := receipt.2 i
      rw [base] at zeroAt
      exact ⟨visited, zeroAt⟩
  | some yRoot =>
      right
      have signed : y = yRoot.eval₂ hom x := by
        have h := compatible.2.2
        simp only [selected] at h
        exact h.symm
      have base : componentBase component = qlinearBase yRoot := by
        simp [componentBase, selected]
      rw [base] at visited
      have zeroAt := receipt.2 i
      rw [base] at zeroAt
      exact ⟨yRoot, signed, visited, zeroAt⟩

theorem accepted_finite_transcripts_identify_cyclic_kernel
    {F : Type} {E : Type} [Field F] [Field E]
    [DecidableEq F] [DecidableEq E] [IsAlgClosed E]
    (hom : F →+* E) (a b : F)
    [(shortCurve (hom a) (hom b)).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : F[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (lowerDescending : List F)
    (encoding : SchoofTorsionRing.fromCoefficients
      (lowerDescending.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve a b).preΨ
        ((2 * d + 1 : Nat) : Int))
    (attempt : ∀ component : RuntimeComponent F,
      RuntimeAttempt (cubic a b) component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        LeafTranscript a b component d lowerDescending)
    (residue : Nat)
    (returned : retryTrace (cubic a b) attempt
      ⟨kernel, none⟩ = some residue) :
    ∃ P : (shortCurve (hom a) (hom b)).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel.map hom = cyclicKernel Point.xCoord P d := by
  apply accepted_retry_witnesses_identify_cyclic_kernel
    hom a b twoNonzero d positive prime kernel monic degree
      lowerDescending encoding divides attempt
  · intro component leafResidue leafResult x y compatible _ _
    exact visits_of_leaf_transcript hom a b component d lowerDescending
      (leafTranscript component leafResidue leafResult) x y compatible
  · exact returned

end Cryptopals.SEAElkiesLeafTranscript
