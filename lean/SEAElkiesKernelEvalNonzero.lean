import SEAElkiesVeluPair

set_option autoImplicit false

/-! The genuine cyclic x-kernel does not vanish at the source curve's
generic x-coordinate. This permits exact logarithmic quotients in its
function field. -/
namespace Cryptopals.SEAElkiesKernelEvalNonzero

open QuadraticTwistCount SEAElkiesCyclicKernel
open WeierstrassCurve WeierstrassCurve.Affine

theorem actual_kernel_generic_eval_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let kernel := (cyclicKernel Point.xCoord point d).map A
    kernel.eval W.genericX ≠ 0 := by
  classical
  dsimp only
  rw [show (cyclicKernel Point.xCoord point d).map
      (algebraMap K (shortCurve a b).FunctionField) =
      ∏ i : Fin d,
        (Polynomial.X - Polynomial.C
          (algebraMap K (shortCurve a b).FunctionField
            (Point.xCoord (halfPoint point d i)))) by
      simp [cyclicKernel, Polynomial.map_prod, Polynomial.map_sub,
        Polynomial.map_X, Polynomial.map_C]]
  simp only [Polynomial.eval_prod, Polynomial.eval_sub,
    Polynomial.eval_X, Polynomial.eval_C]
  exact Finset.prod_ne_zero_iff.mpr (by
    intro i _
    exact sub_ne_zero.mpr
      (genericX_ne_algebraMap (shortCurve a b)
        (Point.xCoord (halfPoint point d i))))

end Cryptopals.SEAElkiesKernelEvalNonzero
