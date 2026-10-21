import SEAElkiesKernelSeriesExtraction
import SEAElkiesKernelIdentification

set_option autoImplicit false

/-! The exact geometric interface for Schoof section 8. The candidate
series has already been proved to implement the Python/C# extraction loop;
here its recovery criterion is instantiated with the genuine cyclic
x-kernel of an elliptic point of order `2*d+1`. The logarithmic-derivative
identity remains an explicit premise pending its Vélu/eta proof, including
identification of the supplied coefficient arrays with actual curves. -/
namespace Cryptopals.SEAElkiesKernelSeriesCorrectness

open Polynomial WeierstrassCurve.Affine
open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesKernelSeriesExtraction SEAEtaJTriangular

/-- The first host logarithm cell is the actual subleading kernel
coefficient. Each distinct abscissa occurs once, rather than once for
each of its positive and negative elliptic points. -/
theorem actual_cyclic_kernel_log_first
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) (positive : 0 < d)
    (sourceCoefficients targetCoefficients : ℕ → ZMod p) :
    elkiesLogarithm (2 * d + 1)
        (∑ i : Fin d, Point.xCoord (halfPoint point d i))
        sourceCoefficients targetCoefficients 1 =
      (cyclicKernel Point.xCoord point d).coeff (d - 1) := by
  rw [elkies_logarithm_first,
    ← coordinate_sum_from_coefficient Point.xCoord point d positive]
  simp

theorem actual_cyclic_kernel_recovered_of_log_derivative
    (p d : ℕ) [Fact (Nat.Prime p)] (small : d < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (_order : addOrderOf point = 2 * d + 1)
    (sourceCoefficients targetCoefficients : ℕ → ZMod p)
    (derivative : ∀ n, 0 < n → n ≤ d →
      let kernel := cyclicKernel Point.xCoord point d
      let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
      ((n : ℕ) : ZMod p) *
          normalizedPolynomialCell (wpUnit sourceCoefficients)
            (fun cell => kernel.coeff (d - cell)) d n =
        ∑ k ∈ Finset.range n,
          ((k + 1 : ℕ) : ZMod p) *
            elkiesLogarithm (2 * d + 1) coordinateSum
              sourceCoefficients targetCoefficients (k + 1) *
            normalizedPolynomialCell (wpUnit sourceCoefficients)
              (fun cell => kernel.coeff (d - cell)) d (n - 1 - k)) :
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm (2 * d + 1) coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        (cyclicKernel Point.xCoord point d).coeff degree := by
  dsimp only
  let kernel := cyclicKernel Point.xCoord point d
  have monic : kernel.Monic := cyclic_kernel_monic Point.xCoord point d
  have degree : kernel.natDegree = d := cyclic_kernel_degree Point.xCoord point d
  have leading : kernel.coeff d = 1 := by
    simpa only [degree] using monic.coeff_natDegree
  have recovered := source_kernel_recovers_actual_of_log_derivative
    p d (2 * d + 1) small
    (∑ i : Fin d, Point.xCoord (halfPoint point d i))
    sourceCoefficients targetCoefficients
    (fun cell => kernel.coeff (d - cell))
    (by simpa only [Nat.sub_zero] using leading)
    (by intro n positive within
        exact derivative n positive within)
  intro index within
  have cancel : d - (d - index) = index := by omega
  simpa only [kernel, cancel] using recovered index within

/-- A single formal identity for the genuine cyclic kernel suffices for
the exact Python/C# coefficient extraction. The geometric task is to
derive this identity from the normalized Vélu quotient and to identify
the eta-derived target coefficients with that quotient. -/
theorem actual_cyclic_kernel_recovered_of_formal_identity
    (p d : ℕ) [Fact (Nat.Prime p)] (small : d < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (order : addOrderOf point = 2 * d + 1)
    (sourceCoefficients targetCoefficients : ℕ → ZMod p)
    (identity :
      let kernel := cyclicKernel Point.xCoord point d
      let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
      let H := normalizedKernelSeries (wpUnit sourceCoefficients)
        (fun cell => kernel.coeff (d - cell)) d
      PowerSeries.derivative H =
        PowerSeries.derivative
          (SEAEtaFormalLaurent.formalPower
            (elkiesLogarithm (2 * d + 1) coordinateSum
              sourceCoefficients targetCoefficients)) * H) :
    let coordinateSum := ∑ i : Fin d, Point.xCoord (halfPoint point d i)
    ∀ degree ≤ d,
      kernelCoefficient sourceCoefficients
          (elkiesLogarithm (2 * d + 1) coordinateSum
            sourceCoefficients targetCoefficients) d degree =
        (cyclicKernel Point.xCoord point d).coeff degree := by
  apply actual_cyclic_kernel_recovered_of_log_derivative p d small a b point
    order sourceCoefficients targetCoefficients
  intro n positive within
  exact formal_log_derivative_implies_host_cells
    (wpUnit sourceCoefficients)
    (fun cell => (cyclicKernel Point.xCoord point d).coeff (d - cell))
    (elkiesLogarithm (2 * d + 1)
      (∑ i : Fin d, Point.xCoord (halfPoint point d i))
      sourceCoefficients targetCoefficients)
    d identity n positive within

end Cryptopals.SEAElkiesKernelSeriesCorrectness
