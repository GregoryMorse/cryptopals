import SEAVeluCyclicKernelTarget
import SEAElkiesNormalizedQuotient

set_option autoImplicit false

/-! A candidate passing the mathematical cyclic-kernel checks has the
genuine subgroup's power-sum Vélu target. The separate identification of
that target with `veluCurve`'s coefficients remains to be proved. -/
namespace Cryptopals.SEAVeluCheckedTarget

open Polynomial QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesNormalizedQuotient SEAVeluCyclicKernelTarget
open SEAElkiesKernelIdentification
open SEAVeluNewtonThree WeierstrassCurve.Affine

theorem checked_kernel_target_from_coefficients
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1)
    (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (closure : ∀ i : Fin d,
      kernel.eval (Point.xCoord (halfPoint point d i)) = 0) :
    let e := Point.equivBaseChangeSelf (shortCurve a b)
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint (e point) d i)
    targetFromHead a b d
        ⟨if 1 ≤ d then kernel.coeff (d - 1) else 0,
         if 2 ≤ d then kernel.coeff (d - 2) else 0,
         if 3 ≤ d then kernel.coeff (d - 3) else 0⟩ =
      (a - 5 * (6 * (roots.map (· ^ 2)).sum + 2 * a * d),
       b - 7 * (10 * (roots.map (· ^ 3)).sum +
         6 * a * roots.sum + 4 * b * d),
       roots.sum) := by
  dsimp only
  rw [checked_kernel_base_change a b point d order kernel monic degree closure]
  exact cyclic_kernel_target_from_coefficients
    Point.xCoord (Point.equivBaseChangeSelf (shortCurve a b) point) d a b

/-- The algebraic acceptance conditions themselves supply the cyclic
generator: no generator or curve order is an input to this certificate. -/
theorem accepted_kernel_target_from_coefficients
    {K : Type*} [Field K] [DecidableEq K] [IsAlgClosed K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (d : ℕ) (positive : 0 < d) (prime : Nat.Prime (2 * d + 1))
    (kernel : K[X]) (monic : kernel.Monic)
    (degree : kernel.natDegree = d)
    (annihilation : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 → (2 * d + 1) • P = 0)
    (closure : ∀ P : (shortCurve a b).Point, P ≠ 0 →
      kernel.eval (Point.xCoord P) = 0 →
      ∀ i : Fin d, kernel.eval (Point.xCoord (halfPoint P d i)) = 0) :
    ∃ point : (shortCurve a b).Point,
      addOrderOf point = 2 * d + 1 ∧
      let roots := (Finset.univ.toList : List (Fin d)).map
        fun i => Point.xCoord (halfPoint point d i)
      targetFromHead a b d
          ⟨if 1 ≤ d then kernel.coeff (d - 1) else 0,
           if 2 ≤ d then kernel.coeff (d - 2) else 0,
           if 3 ≤ d then kernel.coeff (d - 3) else 0⟩ =
        (a - 5 * (6 * (roots.map (· ^ 2)).sum + 2 * a * d),
         b - 7 * (10 * (roots.map (· ^ 3)).sum +
           6 * a * roots.sum + 4 * b * d),
         roots.sum) := by
  obtain ⟨point, order, equal⟩ := checked_factor_supplies_cyclic_kernel
    a b d positive prime kernel monic degree annihilation closure
  refine ⟨point, order, ?_⟩
  rw [equal]
  exact cyclic_kernel_target_from_coefficients Point.xCoord point d a b

end Cryptopals.SEAVeluCheckedTarget
