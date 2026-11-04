import SEAElkiesCheckedMembership
import SchoofFrobeniusTransport
import Mathlib.FieldTheory.IsAlgClosed.AlgebraicClosure

set_option autoImplicit false
set_option Elab.async false

/-! Accepted raw shape supplies a geometric kernel point without a chosen
generator or a point-finding oracle. The positive-degree monic polynomial
has a root in every algebraically closed extension, and its ordinate is
obtained from a square root of the curve cubic. -/
namespace Cryptopals.SEAElkiesCheckedGeometricPoint

open Polynomial SchoofFixedCanonicalArrays QuadraticTwistCount
open SEAElkiesInitialDomain

variable (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (ell : Nat) (kernel : List Int)
variable (value : Nat) (returned : (SEAElkiesCheckedWork.compute csharp p a b ell kernel).result=some (some value))

include value returned

theorem monic_degree : IsMonicOfDegree (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel)) ((ell-1)/2) := by
  obtain ⟨field,level,positive,_⟩ := SEAElkiesCheckedWork.returned_tail csharp p a b ell kernel value returned
  have shape := (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).2.2
  have encoding := SEAElkiesCheckedGuards.shape_encoding ell kernel shape
  have degree := SchoofModulusConstructionWork.output_monic_degree csharp p kernel.dropLast 1 (leading_nonzero p)
  rw [SchoofModulusConstructionWork.output_encoding] at degree
  change IsMonicOfDegree (denote p ((context csharp p a b kernel.dropLast positive).initial++[1])) kernel.dropLast.length at degree
  rw [normalized_polynomial] at degree
  simpa only [SEAKernelGcdMeaning.parent,SEAKernelGcdRawFinish.kernel,encoding,
    SEAElkiesCheckedGuards.shape_degree ell kernel shape] using degree

theorem extension_elliptic {K : Type*} [Field K] [Algebra (ZMod p) K] :
    (shortCurve (a : K) (b : K)).IsElliptic := by
  let _ : (shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic :=
    SEAElkiesCheckedMembership.curve_isElliptic csharp p a b ell kernel value returned
  have mapped : ((shortCurve (a : ZMod p) (b : ZMod p)).baseChange K).IsElliptic := inferInstance
  rw [SchoofFrobeniusTransport.prime_curve_baseChange p a b] at mapped
  exact mapped

theorem exists_point {K : Type*} [Field K] [IsAlgClosed K] [Algebra (ZMod p) K] :
    ∃ (x y : K), ∃ _point : (shortCurve (a : K) (b : K)).Nonsingular x y,
      (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel)).eval₂
        (algebraMap (ZMod p) K) x=0 := by
  let _ : (shortCurve (a : K) (b : K)).IsElliptic := extension_elliptic csharp p a b ell kernel value returned
  let f := SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p kernel)
  let hom := algebraMap (ZMod p) K
  have degree := monic_degree csharp p a b ell kernel value returned
  have mappedDegree : (f.map hom).natDegree=(ell-1)/2 := by
    rw [Polynomial.natDegree_map_of_leadingCoeff_ne_zero hom (by rw [degree.leadingCoeff_eq,map_one]; exact one_ne_zero)]
    exact degree.natDegree_eq
  have level := ((SEAMembershipHeaderWork.accepted_iff csharp p ell).mp
    (SEAElkiesCheckedWork.returned_guards csharp p a b ell kernel value returned).1).2.1
  have nonconstant : (f.map hom).degree≠0 := by
    rw [Polynomial.degree_eq_natDegree (degree.monic.map hom).ne_zero,mappedDegree]
    exact_mod_cast (show (ell-1)/2≠0 by omega)
  obtain ⟨x,root⟩ := IsAlgClosed.exists_root (f.map hom) nonconstant
  obtain ⟨y,square⟩ := IsAlgClosed.exists_pow_nat_eq (x^3+(a : K)*x+(b : K)) (by decide : 0 < 2)
  have equation : (shortCurve (a : K) (b : K)).Equation x y := by
    rw [(shortCurve (a : K) (b : K)).equation_iff]
    simpa [shortCurve] using square
  refine ⟨x,y,(shortCurve (a : K) (b : K)).equation_iff_nonsingular.mp equation,?_⟩
  simpa only [Polynomial.IsRoot,Polynomial.eval_map] using root

end Cryptopals.SEAElkiesCheckedGeometricPoint
