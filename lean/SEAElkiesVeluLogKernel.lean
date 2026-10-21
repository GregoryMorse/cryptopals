import SEAElkiesVeluPair
import SEAElkiesPolynomialChain

set_option autoImplicit false

/-! The actual normalized Vélu pullback is expressed as the second
logarithmic derivative of the *evaluated genuine cyclic kernel*. The
polynomial chain rule removes the last formal derivative notation from
the earlier function-field identity. -/
namespace Cryptopals.SEAElkiesVeluLogKernel

open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesVeluPair
open SEAElkiesPolynomialChain WeierstrassCurve WeierstrassCurve.Affine

theorem actual_velu_x_second_log_kernel
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄K).toAffine.Point) (d : ℕ)
    (order : addOrderOf point = 2 * d + 1) :
    let W := shortCurve a b
    let A := algebraMap K W.FunctionField
    let u : Fin d → K := fun i => Point.xCoord (halfPoint point d i)
    let D := shortInvariantDerivation a b
    let kernel := (cyclicKernel Point.xCoord point d).map A
    let Kx := kernel.eval W.genericX
    letI := cyclicFintype point d order
    veluX W (AddSubgroup.zmultiples point) =
      ((2 * d + 1 : ℕ) : W.FunctionField) * W.genericX -
        2 * A (∑ i : Fin d, u i) -
        D (D Kx / Kx) := by
  dsimp only
  let W := shortCurve a b
  let A := algebraMap K W.FunctionField
  let D := shortInvariantDerivation a b
  let P := cyclicKernel Point.xCoord point d
  let kernel := P.map A
  let Kx := kernel.eval W.genericX
  have chain : D Kx = D W.genericX * kernel.derivative.eval W.genericX :=
    mapped_polynomial_chain D P W.genericX
  rw [short_velu_x_kernel_polynomial_form a b point d order]
  rw [chain]
  congr 1
  congr 1
  ring

end Cryptopals.SEAElkiesVeluLogKernel
