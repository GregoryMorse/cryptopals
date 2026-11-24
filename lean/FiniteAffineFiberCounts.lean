import Mathlib.FieldTheory.Finiteness
import Mathlib.LinearAlgebra.FiniteDimensional.Lemmas

set_option autoImplicit false
set_option Elab.async false

/-! Exact output and conditional fiber counts for affine maps. The
offset represents the base point of a finite affine space, with the
input vector space representing the allowed directions. -/
namespace Cryptopals.FiniteAffineFiberCounts

variable {K V W U : Type*} [Field K]
variable [AddCommGroup V] [Module K V] [AddCommGroup W] [Module K W]

def atPoint (map : V →ₗ[K] W) (offset : W) (x : V) : W := offset + map x

abbrev Fiber (map : V →ₗ[K] W) (offset result : W) :=
  {x : V // atPoint map offset x = result}

theorem attained_iff_range (map : V →ₗ[K] W) (offset result : W) :
    Nonempty (Fiber map offset result) ↔ result - offset ∈ map.range := by
  rw [LinearMap.mem_range]
  constructor
  · rintro ⟨x, found⟩
    exact ⟨x, eq_sub_iff_add_eq.mpr (by rw [add_comm]; exact found)⟩
  · rintro ⟨x, found⟩
    exact ⟨⟨x, by rw [atPoint, add_comm, eq_sub_iff_add_eq.mp found]⟩⟩

def fiberEquivKernel (map : V →ₗ[K] W) (offset result : W) (anchor : Fiber map offset result) :
    Fiber map offset result ≃ map.ker where
  toFun x := ⟨x.val - anchor.val, by
    have same : map x.val = map anchor.val :=
      add_left_cancel (x.property.trans anchor.property.symm)
    rw [LinearMap.mem_ker, map_sub, same, sub_self]⟩
  invFun k := ⟨k.val + anchor.val, by
    simpa only [atPoint, map_add, LinearMap.mem_ker.mp k.property, zero_add] using anchor.property⟩
  left_inv x := Subtype.ext (sub_add_cancel x.val anchor.val)
  right_inv k := Subtype.ext (add_sub_cancel_right k.val anchor.val)

open scoped Classical in
theorem fiber_count [Module.Finite K V] (map : V →ₗ[K] W) (offset result : W) :
    Nat.card (Fiber map offset result) =
      if result - offset ∈ map.range then Nat.card K ^ Module.finrank K map.ker else 0 := by
  classical
  split_ifs with included
  · obtain ⟨anchor⟩ := (attained_iff_range map offset result).mpr included
    rw [Nat.card_congr (fiberEquivKernel map offset result anchor),
      Module.natCard_eq_pow_finrank (K := K) (V := ↥map.ker)]
  · have : IsEmpty (Fiber map offset result) := ⟨fun x => included ((attained_iff_range map offset result).mp ⟨x⟩)⟩
    exact Nat.card_of_isEmpty

abbrev Outcomes (map : V →ₗ[K] W) (offset : W) (event : W → Prop) :=
  {y : W // event y ∧ y - offset ∈ map.range}

noncomputable def eventEquiv (map : V →ₗ[K] W) (offset : W) (event : W → Prop) :
    {x : V // event (atPoint map offset x)} ≃ Outcomes map offset event × map.ker := by
  let projection (x : {v : V // event (atPoint map offset v)}) : Outcomes map offset event :=
    ⟨atPoint map offset x.val, x.property,
      (attained_iff_range map offset _).mp ⟨⟨x.val, rfl⟩⟩⟩
  let align (outcome : Outcomes map offset event) :
      {x : {v : V // event (atPoint map offset v)} // projection x = outcome} ≃
        Fiber map offset outcome.val :=
    { toFun := fun x => ⟨x.val.val, congrArg Subtype.val x.property⟩
      invFun := fun x =>
        ⟨⟨x.val, x.property.symm ▸ outcome.property.1⟩, Subtype.ext x.property⟩
      left_inv := fun _ => Subtype.ext (Subtype.ext rfl)
      right_inv := fun _ => Subtype.ext rfl }
  let anchor (outcome : Outcomes map offset event) :=
    Classical.choice ((attained_iff_range map offset outcome.val).mpr outcome.property.2)
  exact (Equiv.sigmaFiberEquiv projection).symm.trans
    (Equiv.sigmaEquivProdOfEquiv fun outcome =>
      (align outcome).trans (fiberEquivKernel map offset outcome.val (anchor outcome)))

theorem event_count [Module.Finite K V] (map : V →ₗ[K] W) (offset : W) (event : W → Prop) :
    Nat.card {x : V // event (atPoint map offset x)} =
      Nat.card (Outcomes map offset event) * Nat.card K ^ Module.finrank K map.ker := by
  rw [Nat.card_congr (eventEquiv map offset event), Nat.card_prod,
    Module.natCard_eq_pow_finrank (K := K) (V := ↥map.ker)]

theorem space_card_product [Module.Finite K V] (map : V →ₗ[K] W) :
    Nat.card V = Nat.card K ^ Module.finrank K map.range * Nat.card K ^ Module.finrank K map.ker := by
  rw [← pow_add, map.finrank_range_add_finrank_ker]
  exact Module.natCard_eq_pow_finrank

theorem singleton_budget [Module.Finite K V] (map : V →ₗ[K] W) (offset result : W)
    (bitCount : Nat) (budget : 2 ^ bitCount ≤ Nat.card K ^ Module.finrank K map.range) :
    2 ^ bitCount * Nat.card (Fiber map offset result) ≤ Nat.card V := by
  classical
  rw [fiber_count, space_card_product map]
  split_ifs
  · exact Nat.mul_le_mul_right _ budget
  · simp

section TwoMaps

variable [AddCommGroup U] [Module K U]

abbrev JointFiber (first : V →ₗ[K] W) (second : V →ₗ[K] U) (a resultA : W) (b resultB : U) :=
  {x : V // atPoint first a x = resultA ∧ atPoint second b x = resultB}

def conditionalEquiv (first : V →ₗ[K] W) (second : V →ₗ[K] U) (a resultA : W) (b resultB : U)
    (anchor : Fiber first a resultA) :
    JointFiber first second a resultA b resultB ≃
      Fiber (second.domRestrict first.ker) (atPoint second b anchor.val) resultB where
  toFun x := ⟨fiberEquivKernel first a resultA anchor ⟨x.val, x.property.1⟩, by
    change (b + second anchor.val) + second (x.val - anchor.val) = resultB
    rw [map_sub, add_assoc, add_sub_cancel]
    exact x.property.2⟩
  invFun k := ⟨k.val.val + anchor.val, ((fiberEquivKernel first a resultA anchor).symm k.val).property, by
    change b + second (k.val.val + anchor.val) = resultB
    rw [map_add, add_comm (second k.val.val), ← add_assoc]
    exact k.property⟩
  left_inv x := Subtype.ext (sub_add_cancel x.val anchor.val)
  right_inv k := Subtype.ext (Subtype.ext (add_sub_cancel_right k.val.val anchor.val))

open scoped Classical in
theorem conditional_fiber_count [Module.Finite K V]
    (first : V →ₗ[K] W) (second : V →ₗ[K] U) (a resultA : W) (b resultB : U)
    (anchor : Fiber first a resultA) :
    Nat.card (JointFiber first second a resultA b resultB) =
      if resultB - atPoint second b anchor.val ∈ (second.domRestrict first.ker).range then
        Nat.card K ^ Module.finrank K (second.domRestrict first.ker).ker else 0 := by
  classical
  rw [Nat.card_congr (conditionalEquiv first second a resultA b resultB anchor), fiber_count]

theorem conditional_singleton_budget [Module.Finite K V]
    (first : V →ₗ[K] W) (second : V →ₗ[K] U) (a resultA : W) (b resultB : U)
    (anchor : Fiber first a resultA) (bitCount : Nat)
    (budget : 2 ^ bitCount ≤ Nat.card K ^ Module.finrank K (second.domRestrict first.ker).range) :
    2 ^ bitCount * Nat.card (JointFiber first second a resultA b resultB) ≤
      Nat.card (Fiber first a resultA) := by
  rw [Nat.card_congr (conditionalEquiv first second a resultA b resultB anchor),
    Nat.card_congr (fiberEquivKernel first a resultA anchor)]
  exact singleton_budget _ _ _ bitCount budget

end TwoMaps
end Cryptopals.FiniteAffineFiberCounts
