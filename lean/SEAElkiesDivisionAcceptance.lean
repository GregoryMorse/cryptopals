import SEAElkiesKernelIdentification
import SchoofDivisionRoots

set_option autoImplicit false

/-! A literal polynomial-factor check supplies the annihilation premise
of the Elkies kernel theorem. The host's quotient-ring closure check still
needs a source-level refinement. -/
namespace Cryptopals.SEAElkiesDivisionAcceptance

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelIdentification WeierstrassCurve.Affine

theorem annihilation_of_division_factor
    {K : Type} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (ell : ℕ) (odd : ell % 2 = 1) (kernel : K[X])
    (divides : kernel ∣ (SchoofTorsionRing.shortCurve a b).preΨ (ell : Int))
    (P : (shortCurve a b).Point) (nonzero : P ≠ 0)
    (root : kernel.eval (Point.xCoord P) = 0) :
    ell • P = 0 := by
  obtain ⟨Q, hfactor⟩ := divides
  cases P with
  | zero => exact (nonzero rfl).elim
  | some x y hP =>
      have hroot : kernel.eval x = 0 := by
        simpa only [Point.xCoord_some] using root
      have hpsi :
          ((SchoofTorsionRing.shortCurve a b).preΨ (ell : Int)).eval x = 0 := by
        rw [hfactor, Polynomial.eval_mul, hroot, zero_mul]
      exact (SchoofDivisionRoots.odd_root_iff_torsion
        a b ell odd x y hP).mp hpsi

theorem checked_factor_from_division_and_closure
    {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (d : ℕ) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (divides : kernel ∣
      (SchoofTorsionRing.shortCurve a b).preΨ ((2 * d + 1 : ℕ) : Int))
    (closure : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 →
      ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint P d i)) = 0) :
    ∃ P : (shortCurve a b).Point,
      addOrderOf P = 2 * d + 1 ∧
        kernel = cyclicKernel Point.xCoord P d := by
  apply checked_factor_supplies_cyclic_kernel
    a b d positive prime kernel monic degree
  · intro P nonzero root
    exact annihilation_of_division_factor
      a b (2 * d + 1) (by omega) kernel divides P nonzero root
  · exact closure

end Cryptopals.SEAElkiesDivisionAcceptance
