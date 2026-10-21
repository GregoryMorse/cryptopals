import SEAElkiesDivisionAcceptance
import SEAElkiesVisitedKernelRoot

set_option autoImplicit false

/-! Aggregate the precise per-root quotient checks needed to identify an
accepted Elkies factor with the entire cyclic kernel. The witness family
still has to be extracted from literal host splitting and control flow. -/
namespace Cryptopals.SEAElkiesHostCertificateAcceptance

open Polynomial QuadraticTwistCount WeierstrassCurve.Affine
open SEAElkiesCyclicKernel SEAElkiesDivisionAcceptance
open SEAElkiesVisitedKernelRoot SEAElkiesQuotientKernelCheck
open SchoofPairProjective
open SchoofTorsionRing (cubic fromCoefficients zero cubic_evaluate)

theorem accepted_host_witnesses_identify_cyclic_kernel
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (d : Nat) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (lowerDescending : List K)
    (encoding : fromCoefficients (lowerDescending.reverse ++ [1]) = kernel)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve a b).preΨ ((2 * d + 1 : Nat) : Int))
    (visits : ∀ x y : K, (shortCurve a b).Nonsingular x y →
      kernel.eval x = 0 → ∀ i : Fin d,
      ∃ psi : K[X], psi.eval x = 0 ∧
        RunCertificates psi (cubic a b) a (i.val + 1) qinfinity qaffineBase ∧
        (let point := qscalePoint psi (cubic a b) a (i.val + 1) qaffineBase
         (quotientKernelAt psi (cubic a b) point.x point.z
           1 lowerDescending).2 = zero)) :
    ∃ P : (shortCurve a b).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel = cyclicKernel Point.xCoord P d := by
  apply checked_factor_from_division_and_closure
    a b d positive prime kernel monic degree divides
  intro P nonzero root i
  cases P with
  | zero => exact (nonzero rfl).elim
  | some x y onCurve =>
      have kernelRoot : kernel.eval x = 0 := by
        simpa only [Point.xCoord_some] using root
      obtain ⟨psi, componentRoot, checked, vanishes⟩ :=
        visits x y onCurve kernelRoot i
      have killed : (2 * d + 1) •
          (Point.some x y onCurve : (shortCurve a b).Point) = 0 :=
        annihilation_of_division_factor a b (2 * d + 1) (by omega)
          kernel divides (Point.some x y onCurve) nonzero kernelRoot
      have order : addOrderOf
          (Point.some x y onCurve : (shortCurve a b).Point) = 2 * d + 1 :=
        SchoofTraceCRT.prime_torsion_exact_order (2 * d + 1) prime
          (Point.some x y onCurve) nonzero killed
      have multipleNonzero : (i.val + 1) •
          (Point.some x y onCurve : (shortCurve a b).Point) ≠ 0 := by
        simpa only [halfPoint] using
          (half_point_nonzero (Point.some x y onCurve) d order i)
      have curveEquation : y * y = (cubic a b).eval x := by
        have h := onCurve.1
        rw [(shortCurve a b).equation_iff] at h
        simpa [shortCurve, cubic_evaluate, pow_two] using h
      have observed := visited_scalar_kernel_root_of_nonzero
        psi a b x y twoNonzero componentRoot curveEquation onCurve
        (i.val + 1)
        (qscalePoint psi (cubic a b) a (i.val + 1) qaffineBase)
        rfl checked lowerDescending multipleNonzero vanishes
      rw [encoding] at observed
      simpa only [halfPoint, Point.xCoord_some] using observed

end Cryptopals.SEAElkiesHostCertificateAcceptance
