import SEAFieldDivisionWork
import SEAFieldPowerWork
import SEATangentWork
import SEATangentSemantics

set_option autoImplicit false

/-! The tangent-body contracts instantiated by the actual manual scalar
field operations. Every returned component is canonical. Prices depend on
the original modulus and exponent, and remain valid on rejected divisions. -/
namespace Cryptopals.SEAFieldTangentWork

open SEAWorkResult SEATangentWork

def Canonical (p : Nat) (value : Int) : Prop := 0 ≤ value ∧ value < (p : Int)

def scalar (csharp : Bool) (p : Nat) (op : SEAFieldScalarWork.Operation)
    (left right : Int) : Result Int :=
  let result := SEAFieldScalarWork.compute csharp p op left right
  ⟨some result.value,result.work⟩

def arithmetic (csharp : Bool) (p : Nat) : Arithmetic Int where
  constant := fun n => ⟨some (SEAFieldScalarWork.normalize csharp p n),
    SEAFieldScalarWork.normalizeCost csharp p n+1⟩
  add := scalar csharp p .add
  sub := scalar csharp p .sub
  mul := scalar csharp p .mul
  div := fun left right =>
    let result := SEAFieldDivisionWork.compute csharp p left right
    ⟨result.value,result.work⟩
  neg := fun value => scalar csharp p .neg value 0
  power := fun base n =>
    let result := SEAFieldPowerWork.compute csharp p base n
    ⟨some result.value,result.cost⟩

def prices (p : Nat) : Prices where
  constant := fun n => SEAFieldScalarWork.normalizeBudget p n.natAbs.size+1
  add := SEAFieldScalarWork.budget p p.size
  sub := SEAFieldScalarWork.budget p p.size
  mul := SEAFieldScalarWork.budget p p.size
  div := SEAFieldDivisionWork.budget p p.size p.size
  neg := SEAFieldScalarWork.budget p p.size
  power := fun n => SEAFieldPowerWork.budget p p.size n.size

theorem canonical_bits (p : Nat) (value : Int) (valid : Canonical p value) :
    value.natAbs.size ≤ p.size :=
  SchoofCrtStepWork.canonical_bits value p p.size valid (Nat.le_refl _)

theorem scalar_bounded (csharp : Bool) (p : Nat) (positive : 0 < p)
    (op : SEAFieldScalarWork.Operation) (left right : Int)
    (hl : Canonical p left) (hr : Canonical p right) :
    Bounded (Canonical p) (SEAFieldScalarWork.budget p p.size) (scalar csharp p op left right) := by
  refine ⟨SEAFieldScalarWork.complete_cost csharp p p.size positive op left right
    (canonical_bits p left hl) (canonical_bits p right hr),?_⟩
  intro value returned
  have equal := Option.some.inj returned
  rw [← equal]
  exact SEAFieldScalarWork.result_canonical csharp p positive op left right

theorem safe (csharp : Bool) (p : Nat) (positive : 0 < p) :
    Safe (arithmetic csharp p) (prices p) (Canonical p) where
  constant := by
    intro n
    refine ⟨?_,?_⟩
    · change SEAFieldScalarWork.normalizeCost csharp p n+1 ≤
        SEAFieldScalarWork.normalizeBudget p n.natAbs.size+1
      have cost := SEAFieldScalarWork.normalize_complete_cost csharp p n.natAbs.size positive n (Nat.le_refl _)
      omega
    · intro value returned
      have equal := Option.some.inj returned
      rw [← equal]
      exact SEAFieldScalarWork.normalize_canonical csharp p positive n
  add := scalar_bounded csharp p positive .add
  sub := scalar_bounded csharp p positive .sub
  mul := scalar_bounded csharp p positive .mul
  div := by
    intro left right hl hr
    refine ⟨SEAFieldDivisionWork.complete_cost csharp p p.size p.size left right
      (canonical_bits p left hl) (canonical_bits p right hr),?_⟩
    intro value returned
    exact (SEAFieldDivisionWork.returned_canonical csharp p left right value returned).2
  neg := by
    intro value hv
    exact scalar_bounded csharp p positive .neg value 0 hv ⟨by decide,by exact_mod_cast positive⟩
  power := by
    intro base n hb
    refine ⟨SEAFieldPowerWork.complete_cost csharp p p.size n.size n positive base
      (canonical_bits p base hb) (Nat.le_refl _),?_⟩
    intro value returned
    have equal := Option.some.inj returned
    rw [← equal]
    exact SEAFieldPowerWork.compute_canonical csharp p positive base n

theorem constant_complete (csharp : Bool) (p : Nat) (positive : 0 < p) (n : Int) :
    Bounded (Valid (Canonical p))
      ((prices p).constant n+(prices p).constant 0+2)
      (constant (arithmetic csharp p) n) :=
  constant_bounded _ _ _ (safe csharp p positive) n

theorem add_complete (csharp : Bool) (p : Nat) (positive : 0 < p)
    (a b : Jet Int) (ha : Valid (Canonical p) a) (hb : Valid (Canonical p) b) :
    Bounded (Valid (Canonical p)) (2*(prices p).add+2)
      (componentwise (arithmetic csharp p).add a b) :=
  add_bounded _ _ _ (safe csharp p positive) a b ha hb

theorem sub_complete (csharp : Bool) (p : Nat) (positive : 0 < p)
    (a b : Jet Int) (ha : Valid (Canonical p) a) (hb : Valid (Canonical p) b) :
    Bounded (Valid (Canonical p)) (2*(prices p).sub+2)
      (componentwise (arithmetic csharp p).sub a b) :=
  sub_bounded _ _ _ (safe csharp p positive) a b ha hb

theorem negative_complete (csharp : Bool) (p : Nat) (positive : 0 < p)
    (a : Jet Int) (ha : Valid (Canonical p) a) :
    Bounded (Valid (Canonical p)) (2*(prices p).neg+2)
      (negative (arithmetic csharp p) a) :=
  negative_bounded _ _ _ (safe csharp p positive) a ha

theorem product_complete (csharp : Bool) (p : Nat) (positive : 0 < p)
    (a b : Jet Int) (ha : Valid (Canonical p) a) (hb : Valid (Canonical p) b) :
    Bounded (Valid (Canonical p)) (3*(prices p).mul+(prices p).add+4)
      (product (arithmetic csharp p) a b) :=
  product_bounded _ _ _ (safe csharp p positive) a b ha hb

theorem quotient_complete (csharp : Bool) (p : Nat) (positive : 0 < p)
    (a b : Jet Int) (ha : Valid (Canonical p) a) (hb : Valid (Canonical p) b) :
    Bounded (Valid (Canonical p)) (2*(prices p).div+(prices p).mul+(prices p).sub+4)
      (quotient (arithmetic csharp p) a b) :=
  quotient_bounded _ _ _ (safe csharp p positive) a b ha hb

theorem exponent_complete (csharp : Bool) (p : Nat) (positive : 0 < p)
    (a : Jet Int) (ha : Valid (Canonical p) a) (n : Nat) :
    Bounded (Valid (Canonical p)) (exponentBudget (prices p) n)
      (exponent (arithmetic csharp p) a n) :=
  exponent_bounded _ _ _ (safe csharp p positive) a ha n

theorem scalar_field (csharp : Bool) (p : Nat) (positive : 0 < p)
    (op : SEAFieldScalarWork.Operation) (left right result : Int)
    (returned : (scalar csharp p op left right).value=some result) :
    (result : ZMod p)=(SEAFieldScalarWork.raw op left right : ZMod p) := by
  have equal := Option.some.inj returned
  rw [← equal]
  exact SEAFieldScalarWork.result_field csharp p positive op left right

theorem interprets (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    SEATangentSemantics.Interprets (arithmetic csharp p) (fun value : Int => (value : ZMod p)) where
  constant := by
    intro n result returned
    have equal := Option.some.inj returned
    rw [← equal]
    exact SEAFieldScalarWork.normalize_field csharp p (Fact.out : Nat.Prime p).pos n
  add := by
    intro a b result returned
    simpa only [SEAFieldScalarWork.raw,Int.cast_add] using
      scalar_field csharp p (Fact.out : Nat.Prime p).pos .add a b result returned
  sub := by
    intro a b result returned
    simpa only [SEAFieldScalarWork.raw,Int.cast_sub] using
      scalar_field csharp p (Fact.out : Nat.Prime p).pos .sub a b result returned
  mul := by
    intro a b result returned
    simpa only [SEAFieldScalarWork.raw,Int.cast_mul] using
      scalar_field csharp p (Fact.out : Nat.Prime p).pos .mul a b result returned
  div := SEAFieldDivisionWork.returned_field csharp p
  neg := by
    intro a result returned
    simpa only [SEAFieldScalarWork.raw,Int.cast_neg] using
      scalar_field csharp p (Fact.out : Nat.Prime p).pos .neg a 0 result returned
  power := by
    intro a n result returned
    have equal := Option.some.inj returned
    rw [← equal]
    exact SEAFieldPowerWork.compute_field csharp p (Fact.out : Nat.Prime p).pos a n

end Cryptopals.SEAFieldTangentWork
