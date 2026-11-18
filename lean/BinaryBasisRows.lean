import Mathlib.Algebra.Module.Submodule.Equiv
import Mathlib.Data.ZMod.Basic
import Mathlib.LinearAlgebra.Basis.Defs
import Init.Data.BitVec.Basic

/-! Coordinate semantics for a supplied matrix of binary rows. -/

namespace Cryptopals.BinaryBasisRows

open Module
open scoped BigOperators

abbrev Binary := ZMod 2

def bitScalar (bit : Bool) : Binary := if bit then 1 else 0

def rowMap {width height : Nat} (rows : Fin height → BitVec width) :
    (Fin width → Binary) →ₗ[Binary] (Fin height → Binary) where
  toFun coordinates row :=
    ∑ column, bitScalar ((rows row).getLsbD column.val) * coordinates column
  map_add' left right := by
    funext row
    simp only [Pi.add_apply, mul_add, Finset.sum_add_distrib]
  map_smul' scalar coordinates := by
    funext row
    simp only [Pi.smul_apply, smul_eq_mul, RingHom.id_apply, Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro column _
    ac_rfl

theorem row_map_apply {width height : Nat} (rows : Fin height → BitVec width)
    (coordinates : Fin width → Binary) (row : Fin height) :
    rowMap rows coordinates row =
      ∑ column, bitScalar ((rows row).getLsbD column.val) * coordinates column :=
  rfl

section FiniteBases

variable {width height : Nat} {V W : Type*}
variable [AddCommGroup V] [Module Binary V] [AddCommGroup W] [Module Binary W]

def EntriesAgree (rows : Fin height → BitVec width) (source : Basis (Fin width) Binary V)
    (target : Basis (Fin height) Binary W) (map : V →ₗ[Binary] W) : Prop :=
  ∀ row column, bitScalar ((rows row).getLsbD column.val) = target.equivFun (map (source column)) row

variable (rows : Fin height → BitVec width) (source : Basis (Fin width) Binary V)
variable (target : Basis (Fin height) Binary W) (map : V →ₗ[Binary] W)

theorem represents_iff_entries :
    (rowMap rows).comp source.equivFun.toLinearMap = target.equivFun.toLinearMap.comp map ↔
      EntriesAgree rows source target map := by
  constructor
  · intro equal row column
    have atBasis := congrArg (fun f : V →ₗ[Binary] (Fin height → Binary) => f (source column) row) equal
    have entry : rowMap rows (source.equivFun (source column)) row =
        bitScalar ((rows row).getLsbD column.val) := by
      rw [row_map_apply]
      simp only [Basis.equivFun_self]
      rw [Finset.sum_eq_single column]
      · simp
      · intro other _ different
        simp [Ne.symm different]
      · simp
    exact entry.symm.trans atBasis
  · intro agree
    apply LinearMap.ext
    intro vector
    funext row
    have expanded := congrArg (fun x : V => target.equivFun (map x) row) (source.sum_equivFun vector)
    simp only [map_sum, map_smul, Finset.sum_apply, Pi.smul_apply, smul_eq_mul] at expanded
    change rowMap rows (source.equivFun vector) row = target.equivFun (map vector) row
    rw [row_map_apply, ← expanded]
    apply Finset.sum_congr rfl
    intro column _
    rw [agree row column, mul_comm]

theorem row_system_iff (agree : EntriesAgree rows source target map) (input : V) (result : W) :
    (∀ row, rowMap rows (source.equivFun input) row = target.equivFun result row) ↔
      map input = result := by
  have representation := (represents_iff_entries rows source target map).2 agree
  have evaluated : rowMap rows (source.equivFun input) = target.equivFun (map input) :=
    LinearMap.congr_fun representation input
  rw [evaluated]
  constructor
  · intro entries
    exact target.equivFun.injective (funext entries)
  · intro equal row
    rw [equal]

theorem row_kernel_eq (agree : EntriesAgree rows source target map) :
    (rowMap rows).ker.comap source.equivFun.toLinearMap = map.ker := by
  ext input
  change (rowMap rows (source.equivFun input) = 0) ↔ map input = 0
  rw [← row_system_iff rows source target map agree input 0, map_zero]
  exact ⟨fun equal row => congrFun equal row, funext⟩

noncomputable def coordinateKernelEquiv (agree : EntriesAgree rows source target map) :
    map.ker ≃ₗ[Binary] (rowMap rows).ker :=
  (LinearEquiv.ofEq _ _ (row_kernel_eq rows source target map agree).symm).trans
    (source.equivFun.ofSubmodule' (rowMap rows).ker)

theorem coordinate_kernel_apply (agree : EntriesAgree rows source target map) (input : map.ker) :
    (coordinateKernelEquiv rows source target map agree input).val = source.equivFun input.val := by
  rfl

noncomputable def transportBasis {indices : Type*} (agree : EntriesAgree rows source target map)
    (basis : Basis indices Binary (rowMap rows).ker) : Basis indices Binary map.ker :=
  basis.map (coordinateKernelEquiv rows source target map agree).symm

theorem transport_basis_coordinates {indices : Type*} (agree : EntriesAgree rows source target map)
    (basis : Basis indices Binary (rowMap rows).ker) (index : indices) :
    source.equivFun ((transportBasis rows source target map agree basis) index).val =
      (basis index).val := by
  rw [← coordinate_kernel_apply rows source target map agree]
  change (coordinateKernelEquiv rows source target map agree
    ((coordinateKernelEquiv rows source target map agree).symm (basis index))).val = _
  rw [LinearEquiv.apply_symm_apply]

end FiniteBases

end Cryptopals.BinaryBasisRows
