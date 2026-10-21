import SEAElkiesSelectedRootReturn

set_option autoImplicit false

/-! Align the accepted source factor's base-changed curve with the
integer-coefficient curve used by the signed trace scan. -/
namespace Cryptopals.SEAElkiesAcceptedGeneratorCast

open Polynomial SEAElkiesCyclicKernel

set_option linter.style.haveILetI false in
theorem accepted_generator_cast
    (p d : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    {K : Type} [Field K] [Algebra (ZMod p) K] [DecidableEq K]
    [(QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (kernel : Polynomial (ZMod p))
    (accepted :
      ∃ generator : (QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod p) K) (a : ZMod p))
        ((algebraMap (ZMod p) K) (b : ZMod p))).Point,
        addOrderOf generator = 2 * d + 1 ∧
          kernel.map (algebraMap (ZMod p) K) =
            cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d) :
    ∃ generator : (QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point,
      addOrderOf generator = 2 * d + 1 ∧
        kernel.map (algebraMap (ZMod p) K) =
          cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d := by
  have same : QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p)) =
        QuadraticTwistCount.shortCurve (a : K) (b : K) := by simp
  let property (curve : WeierstrassCurve.Affine K) : Prop :=
    ∃ elliptic : curve.IsElliptic,
      letI : curve.IsElliptic := elliptic
      ∃ generator : curve.Point,
        addOrderOf generator = 2 * d + 1 ∧
          kernel.map (algebraMap (ZMod p) K) =
            cyclicKernel WeierstrassCurve.Affine.Point.xCoord generator d
  have mappedElliptic : (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic := by
    rw [same]
    infer_instance
  have source : property (QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))) :=
    ⟨mappedElliptic, accepted⟩
  have target : property (QuadraticTwistCount.shortCurve
      (a : K) (b : K)) := same ▸ source
  rcases target with ⟨_, generator, order, full⟩
  exact ⟨generator, order, full⟩

end Cryptopals.SEAElkiesAcceptedGeneratorCast
