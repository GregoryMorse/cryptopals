import SEAKernelConstructionHost
import SEAKernelSeriesNaturality

set_option autoImplicit false
set_option Elab.async false

/-! Executed integer arrays identify the actual cyclic x-kernel even when
its generator is defined only over an extension. The target curve and
abscissa sum are the explicit geometric inputs of the reconstruction
problem; they are not assumed successful execution or cost premises. -/
namespace Cryptopals.SEAKernelConstructionGeometry

open SEAKernelConstructionPrograms SEAKernelConstructionCompletion SEAKernelConstructionHost
open QuadraticTwistCount SEAElkiesCyclicKernel SEAElkiesKernelIdentification
open WeierstrassCurve.Affine

theorem returned_actual_kernel_prime_extension
    {F : Type*} [Field F] [DecidableEq F]
    (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Algebra (ZMod p) F] (field : 3<p)
    (a b targetA targetB coordinateSum : Int) (answer : List Int)
    (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer)
    [(shortCurve (algebraMap (ZMod p) F (a : ZMod p)) (algebraMap (ZMod p) F (b : ZMod p))).IsElliptic]
    (point : ((shortCurve (algebraMap (ZMod p) F (a : ZMod p))
      (algebraMap (ZMod p) F (b : ZMod p)))⁄F).toAffine.Point)
    (order : addOrderOf point=ell) :
    ∃ orderDegree : addOrderOf point=2*degree ell+1,
      letI := cyclicFintype point (degree ell) orderDegree
      let W := veluCurve (shortCurve (algebraMap (ZMod p) F (a : ZMod p))
        (algebraMap (ZMod p) F (b : ZMod p))) (AddSubgroup.zmultiples point)
      algebraMap (ZMod p) F (targetA : ZMod p)=W.a₄ →
      algebraMap (ZMod p) F (targetB : ZMod p)=W.a₆ →
      algebraMap (ZMod p) F (coordinateSum : ZMod p)=
        (∑ i : Fin (degree ell), Point.xCoord (halfPoint point (degree ell) i)) →
      (polynomial p answer).map (algebraMap (ZMod p) F)=cyclicKernel Point.xCoord point (degree ell) := by
  have done := returned_body csharp p ell a b targetA targetB coordinateSum answer returned
  have conditions := (SEAKernelHeaderWork.accepted_iff csharp p ell).mp done.1
  have odd : ell%2=1 := Nat.odd_iff.mp (conditions.2.2.1.odd_of_ne_two (by omega))
  have split : 2*degree ell+1=ell := SEACoefficientIndices.degree_split ell odd
  have positive : 1 ≤ degree ell := SEACoefficientIndices.degree_positive ell conditions.2.1
  have level : degree ell ≤ ell := by unfold degree SEACoefficientIndices.degree; omega
  have bound := (body_return_iff_characteristic csharp p ell (degree ell) field positive level
    a b targetA targetB coordinateSum).mp ⟨answer,done.2⟩
  have orderDegree : addOrderOf point=2*degree ell+1 := order.trans split.symm
  refine ⟨orderDegree,?_⟩
  let _ := cyclicFintype point (degree ell) orderDegree
  dsimp only
  intro targetAExact targetBExact sumExact
  rw [returned_polynomial csharp p ell field a b targetA targetB coordinateSum answer returned,
    SEAKernelSeriesNaturality.map_host_kernel,targetAExact,targetBExact,sumExact]
  have actual := SEAFieldHostKernel59.host_kernel_eq_actual_prime_extension p (degree ell)
    (by omega) bound (algebraMap (ZMod p) F (a : ZMod p)) (algebraMap (ZMod p) F (b : ZMod p)) point orderDegree
  simpa only [split] using actual

end Cryptopals.SEAKernelConstructionGeometry
