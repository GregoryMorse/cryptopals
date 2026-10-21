import SEAElkiesAcceptedRetryReturn

set_option autoImplicit false

/-! A full prime-order cyclic kernel certificate supplies a concrete
nonzero affine point compatible with the retry controller's initial
kernel component. -/
namespace Cryptopals.SEAElkiesAcceptedStartPoint

open Polynomial SchoofSplitTermination SEAElkiesCyclicKernel
open WeierstrassCurve.Affine

theorem accepted_generator_supplies_start_point
    (p d : Nat) [Fact (Nat.Prime p)]
    [Fact (Nat.Prime (2 * d + 1))]
    (a b : Int) (positive : 0 < d)
    {K : Type} [Field K] [Algebra (ZMod p) K] [DecidableEq K]
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (kernel : Polynomial (ZMod p))
    (accepted :
      ∃ generator : (QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point,
        addOrderOf generator = 2 * d + 1 ∧
          kernel.map (algebraMap (ZMod p) K) =
            cyclicKernel Point.xCoord generator d) :
    ∃ (x y : K), ∃ _onCurve : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y,
      (⟨kernel, none⟩ : RuntimeComponent (ZMod p)).compatibleOver
        (algebraMap (ZMod p) K)
        (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) x y := by
  obtain ⟨generator, order, full⟩ := accepted
  have nonzero : generator ≠ 0 := by
    intro zero
    rw [zero] at order
    simp at order
    omega
  have root : (kernel.map (algebraMap (ZMod p) K)).eval
      (Point.xCoord generator) = 0 := by
    rw [full]
    apply (cyclic_kernel_root_iff generator d order Point.xCoord
      Point.xCoord_neg
      (SEAElkiesKernelIdentification.abscissa_fibers (a : K) (b : K))
      generator nonzero).mpr
    exact ⟨1, by simp⟩
  cases generator with
  | zero => exact False.elim (nonzero rfl)
  | some x y onCurve =>
      have cubicMap :
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)).map
            (algebraMap (ZMod p) K) =
              SchoofTorsionRing.cubic (a : K) (b : K) := by
        simp [SchoofTorsionRing.cubic]
      have equationK : y * y =
          (SchoofTorsionRing.cubic (a : K) (b : K)).eval x := by
        have h := onCurve.1
        rw [(QuadraticTwistCount.shortCurve (a : K) (b : K)).equation_iff] at h
        simpa [QuadraticTwistCount.shortCurve, SchoofTorsionRing.cubic,
          pow_two] using h
      have curveEquation : y * y =
          (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)).eval₂
            (algebraMap (ZMod p) K) x := by
        rw [← Polynomial.eval_map, cubicMap]
        exact equationK
      refine ⟨x, y, onCurve, ?_, ?_, trivial⟩
      · change (kernel.map (algebraMap (ZMod p) K)).eval x = 0 at root
        simpa only [Polynomial.eval_map] using root
      · simpa [pow_two] using curveEquation

end Cryptopals.SEAElkiesAcceptedStartPoint
