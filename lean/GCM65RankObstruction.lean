import GCM65MooreInjective
import GF128Rabin
import Mathlib.LinearAlgebra.FiniteDimensional.Basic
import Mathlib.Algebra.Polynomial.Roots

/-! A rank proof that avoids computing the Frobenius trace adjoint.
Any nonzero additive polynomial of degree at most 2^16 has at most 2^16
zeros. A linear map whose image is killed by seventeen independent output
coordinates has a kernel of dimension at least seventeen, hence at least
2^17 zeros. This is the abstract obstruction behind Challenge 65's full
homogeneous matrix rank. -/
namespace Cryptopals.GCMLengthExtension

open Cryptopals.GF128Rabin
open Module
open Polynomial

set_option maxRecDepth 10000
set_option linter.style.haveILetI false

noncomputable def fieldBasis :
    Basis (Fin GF128Polynomial.modulus.natDegree) (ZMod 2) GCMField :=
  (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).basis

private local instance : FiniteDimensional (ZMod 2) GCMField :=
  fieldBasis.finiteDimensional_of_finite

private local instance : Finite GCMField :=
  Finite.of_injective fieldBasis.repr fieldBasis.repr.injective

theorem field_finrank_128 :
    Module.finrank (ZMod 2) GCMField = 128 := by
  calc
    Module.finrank (ZMod 2) GCMField =
        GF128Polynomial.modulus.natDegree := by
      exact (AdjoinRoot.powerBasis GF128Polynomial.modulus_ne_zero).finrank
    _ = 128 := GF128Polynomial.modulus_natDegree

/-- Seventeen surjective output coordinates cannot annihilate the image of
a nonzero polynomial of degree at most 2^16. The field cardinality and
the exact 128-bit dimension are established independently in `GF128Rabin`. -/
theorem polynomial_zero_of_seventeen_coordinate_collapse
    (p : GCMField[X])
    (linear : GCMField →ₗ[ZMod 2] GCMField)
    (coordinates : GCMField →ₗ[ZMod 2] (Fin 17 → ZMod 2))
    (eval_eq : ∀ x, linear x = p.eval x)
    (degree : p.natDegree ≤ 2 ^ 16)
    (coordinate_surjective : Function.Surjective coordinates)
    (collapsed : ∀ x, coordinates (linear x) = 0) :
    p = 0 := by
  have rangeCoordinates : LinearMap.range coordinates = ⊤ :=
    LinearMap.range_eq_top.mpr coordinate_surjective
  have coordinateKernel :
      Module.finrank (ZMod 2) (LinearMap.ker coordinates) = 111 := by
    have rankNullity := coordinates.finrank_range_add_finrank_ker
    rw [rangeCoordinates, finrank_top, Module.finrank_fin_fun,
      field_finrank_128] at rankNullity
    omega
  have imageInKernel :
      LinearMap.range linear ≤ LinearMap.ker coordinates := by
    intro value member
    obtain ⟨source, rfl⟩ := member
    exact collapsed source
  have rangeBound :
      Module.finrank (ZMod 2) (LinearMap.range linear) ≤ 111 := by
    calc
      _ ≤ Module.finrank (ZMod 2) (LinearMap.ker coordinates) :=
        Submodule.finrank_mono imageInKernel
      _ = 111 := coordinateKernel
  have kernelDimension :
      17 ≤ Module.finrank (ZMod 2) (LinearMap.ker linear) := by
    have rankNullity := linear.finrank_range_add_finrank_ker
    rw [field_finrank_128] at rankNullity
    omega
  letI : Fintype (LinearMap.ker linear) := Fintype.ofFinite _
  have kernelCard :
      Fintype.card (LinearMap.ker linear) =
        2 ^ Module.finrank (ZMod 2) (LinearMap.ker linear) := by
    rw [← Nat.card_eq_fintype_card,
      Module.natCard_eq_pow_finrank (K := ZMod 2)]
    simp
  apply Polynomial.eq_zero_of_natDegree_lt_card_of_eval_eq_zero
    p (f := fun value : LinearMap.ker linear => (value : GCMField))
    Subtype.val_injective
  · intro value
    rw [← eval_eq]
    simpa only [LinearMap.mem_ker] using value.property
  · rw [kernelCard]
    have strict : 2 ^ 16 < 2 ^ 17 := by decide
    exact lt_of_le_of_lt degree
      (lt_of_lt_of_le strict
        (Nat.pow_le_pow_right (by omega : 0 < 2) kernelDimension))

end Cryptopals.GCMLengthExtension
