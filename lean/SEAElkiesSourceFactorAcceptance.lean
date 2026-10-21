import SEAElkiesSourceBranchTrace
import SchoofDivisionSource

set_option autoImplicit false

/-! A zero remainder from the hosts' low-first coefficient divider is an
actual factor of the odd division polynomial, not a factor oracle. This
replaces the abstract divisibility premise at the final Elkies acceptance
boundary with a source-shaped finite check. -/
namespace Cryptopals.SEAElkiesSourceFactorAcceptance

open Polynomial
open SchoofTorsionRing (fromCoefficients)
open SchoofIntBridge SchoofDivisionSource
open SEAElkiesSourceBranchTrace SchoofSplitTermination
open QuadraticTwistCount SEAElkiesCyclicKernel
open WeierstrassCurve.Affine

theorem source_monic_kernel_degree
    (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :
    (fromCoefficients (castCoefficients p (initial ++ [1]))).Monic ∧
      (fromCoefficients (castCoefficients p (initial ++ [1]))).natDegree =
        initial.length := by
  have certified := normalized_modulus_isMonicOfDegree p initial 1 1
    (by simp)
  simp only [normalized_polynomial_is_scaled, Int.cast_one,
    map_one, mul_one] at certified
  exact ⟨certified.monic, certified.natDegree_eq⟩

theorem source_checked_factor_divides
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ell : Nat)
    (largeField : 3 < p) (positive : 0 < ell) (odd : ell % 2 = 1)
    (coefficients initial : List Int) (lead inverseLead : Int)
    (returned : divisionPolynomial p a b ell = some coefficients)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (remainderZero :
      (sourceDivisionResult p initial coefficients lead inverseLead
        inverseLaw).2 = []) :
    fromCoefficients (castCoefficients p (initial ++ [lead])) ∣
      (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (ell : Int) := by
  have reconstruction := (sourceDivisionResult_certificate p initial
    coefficients lead inverseLead inverseLaw).1
  rw [remainderZero] at reconstruction
  have empty : fromCoefficients (castCoefficients p ([] : List Int)) =
      (0 : Polynomial (ZMod p)) := by
    simp [castCoefficients, SchoofTorsionRing.fromCoefficients_empty]
  rw [empty, zero_add] at reconstruction
  rw [← divisionPolynomial_returned_meaning p a b ell largeField
    positive odd coefficients returned]
  exact ⟨fromCoefficients (castCoefficients p
    (sourceDivisionResult p initial coefficients lead inverseLead
      inverseLaw).1), reconstruction.symm⟩

theorem accepted_source_checked_factor_identifies_cyclic_kernel
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (largeField : 3 < p)
    {E : Type} [Field E] [DecidableEq E] [IsAlgClosed E]
    (hom : ZMod p →+* E)
    [(QuadraticTwistCount.shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : (ZMod p)[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (lowerDescending : List (ZMod p))
    (encoding : fromCoefficients (lowerDescending.reverse ++ [1]) = kernel)
    (coefficients initial : List Int) (lead inverseLead : Int)
    (kernelEncoding :
      fromCoefficients (castCoefficients p (initial ++ [lead])) = kernel)
    (divisionReturned : divisionPolynomial p a b (2 * d + 1) =
      some coefficients)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)
    (remainderZero :
      (sourceDivisionResult p initial coefficients lead inverseLead
        inverseLaw).2 = [])
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SourceLeafTranscript (a : ZMod p) (b : ZMod p)
          component d lowerDescending)
    (residue : Nat)
    (accepted : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨kernel, none⟩ = some residue) :
    ∃ P : (QuadraticTwistCount.shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel.map hom = cyclicKernel Point.xCoord P d := by
  have odd : (2 * d + 1) % 2 = 1 := by omega
  have rawDivides := source_checked_factor_divides p a b (2 * d + 1)
    largeField (by omega) odd coefficients initial lead inverseLead
    divisionReturned inverseLaw remainderZero
  have divides : kernel ∣
      (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ
        ((2 * d + 1 : Nat) : Int) := by
    rw [← kernelEncoding]
    exact rawDivides
  exact accepted_source_branch_transcripts_identify_cyclic_kernel
    hom (a : ZMod p) (b : ZMod p) twoNonzero d positive prime kernel
    monic degree lowerDescending encoding divides attempt leafTranscript
    residue accepted

/-- The host-facing form uses only a low-first monic kernel array of the
required length. Monicity, degree, coefficient orientation, and the odd
division factor all follow from those finite array checks. -/
theorem accepted_source_kernel_array_identifies_cyclic_kernel
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (largeField : 3 < p)
    {E : Type} [Field E] [DecidableEq E] [IsAlgClosed E]
    (hom : ZMod p →+* E)
    [(QuadraticTwistCount.shortCurve (hom (a : ZMod p)) (hom (b : ZMod p))).IsElliptic]
    (twoNonzero : (2 : E) ≠ 0)
    (initial : List Int) (positive : 0 < initial.length)
    (prime : Nat.Prime (2 * initial.length + 1))
    (coefficients : List Int)
    (divisionReturned : divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (sourceDivisionResult p initial coefficients 1 1
        (by simp)).2 = [])
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SourceLeafTranscript (a : ZMod p) (b : ZMod p) component
          initial.length (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue) :
    ∃ P : (QuadraticTwistCount.shortCurve
      (hom (a : ZMod p)) (hom (b : ZMod p))).Point,
      addOrderOf P = 2 * initial.length + 1 ∧
        (fromCoefficients (castCoefficients p (initial ++ [1]))).map hom =
          cyclicKernel Point.xCoord P initial.length := by
  have shape := source_monic_kernel_degree p initial
  have encoding : fromCoefficients
      ((castCoefficients p initial).reverse.reverse ++ [1]) =
        fromCoefficients (castCoefficients p (initial ++ [1])) := by
    simp [castCoefficients_append, castCoefficients]
  exact accepted_source_checked_factor_identifies_cyclic_kernel
    p a b largeField hom twoNonzero initial.length positive prime
    (fromCoefficients (castCoefficients p (initial ++ [1])))
    shape.1 shape.2 (castCoefficients p initial).reverse
    encoding coefficients initial 1 1 rfl divisionReturned (by simp)
    remainderZero attempt leafTranscript residue accepted

end Cryptopals.SEAElkiesSourceFactorAcceptance
