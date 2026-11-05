import SEAFieldScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! Literal Atkin 2x2 integer products. Each cell forms two unreduced
products and their sum before one host-specific field normalization. -/
namespace Cryptopals.SEAAtkinMatrixWork

open SchoofCrtStepWork SEAFieldScalarWork

@[ext] structure Value where
  a : Int
  b : Int
  c : Int
  d : Int
  deriving DecidableEq

def Bounded (bits : Nat) (value : Value) : Prop :=
  value.a.natAbs.size≤bits ∧ value.b.natAbs.size≤bits ∧
    value.c.natAbs.size≤bits ∧ value.d.natAbs.size≤bits

def Canonical (p : Nat) (value : Value) : Prop :=
  (0≤value.a ∧ value.a<p) ∧ (0≤value.b ∧ value.b<p) ∧
    (0≤value.c ∧ value.c<p) ∧ (0≤value.d ∧ value.d<p)

def raw (a b c d : Int) : Int := a*b+c*d

def cell (csharp : Bool) (p : Nat) (a b c d : Int) : Int :=
  normalize csharp p (raw a b c d)

def cellCost (csharp : Bool) (p : Nat) (a b c d : Int) : Nat :=
  charge a b+charge c d+charge (a*b) (c*d)+
    normalizeCost csharp p (raw a b c d)+charge (cell csharp p a b c d) 0+8

def cellBudget (p bits : Nat) : Nat :=
  3*(4*bits+1)^2+normalizeBudget p (2*bits+1)+(2*p.size+1)^2+8

structure Report where
  value : Value
  work : Nat

def compute (csharp : Bool) (p : Nat) (left right : Value) : Report :=
  ⟨⟨cell csharp p left.a right.a left.b right.c,
     cell csharp p left.a right.b left.b right.d,
     cell csharp p left.c right.a left.d right.c,
     cell csharp p left.c right.b left.d right.d⟩,
   cellCost csharp p left.a right.a left.b right.c+
   cellCost csharp p left.a right.b left.b right.d+
   cellCost csharp p left.c right.a left.d right.c+
   cellCost csharp p left.c right.b left.d right.d+12⟩

def budget (p bits : Nat) : Nat := 4*cellBudget p bits+12

theorem raw_bits (a b c d : Int) (bits : Nat)
    (ha : a.natAbs.size≤bits) (hb : b.natAbs.size≤bits)
    (hc : c.natAbs.size≤bits) (hd : d.natAbs.size≤bits) :
    (raw a b c d).natAbs.size≤2*bits+1 := by
  have first := signed_product_bits a b bits bits ha hb
  have second := signed_product_bits c d bits bits hc hd
  exact sum_bits (a*b) (c*d) (2*bits) (by omega) (by omega)

theorem cell_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (a b c d : Int) :
    0≤cell csharp p a b c d ∧ cell csharp p a b c d<p :=
  normalize_canonical csharp p positive _

theorem cell_bits (csharp : Bool) (p : Nat) (positive : 0<p) (a b c d : Int) :
    (cell csharp p a b c d).natAbs.size≤p.size :=
  normalize_bits csharp p positive _

theorem cell_cost (csharp : Bool) (p bits : Nat) (positive : 0<p) (a b c d : Int)
    (ha : a.natAbs.size≤bits) (hb : b.natAbs.size≤bits)
    (hc : c.natAbs.size≤bits) (hd : d.natAbs.size≤bits) :
    cellCost csharp p a b c d≤cellBudget p bits := by
  have first := charge_bound a b (2*bits) (by omega) (by omega)
  have second := charge_bound c d (2*bits) (by omega) (by omega)
  have products := charge_bound (a*b) (c*d) (2*bits)
    (by have := signed_product_bits a b bits bits ha hb; omega)
    (by have := signed_product_bits c d bits bits hc hd; omega)
  have reduced := normalize_complete_cost csharp p (2*bits+1) positive _ (raw_bits a b c d bits ha hb hc hd)
  have copied := charge_bound (cell csharp p a b c d) 0 p.size (cell_bits csharp p positive a b c d) (by simp)
  unfold cellCost cellBudget
  have same : 2*(2*bits)+1=4*bits+1 := by omega
  rw [same] at first second products
  omega

theorem canonical_bits (p : Nat) (value : Value) (canonical : Canonical p value) : Bounded p.size value :=
  ⟨SchoofCrtStepWork.canonical_bits value.a p p.size canonical.1 (Nat.le_refl _),
   SchoofCrtStepWork.canonical_bits value.b p p.size canonical.2.1 (Nat.le_refl _),
   SchoofCrtStepWork.canonical_bits value.c p p.size canonical.2.2.1 (Nat.le_refl _),
   SchoofCrtStepWork.canonical_bits value.d p p.size canonical.2.2.2 (Nat.le_refl _)⟩

theorem bounded_mono (left right : Nat) (le : left≤right) (value : Value) (bounded : Bounded left value) :
    Bounded right value := ⟨bounded.1.trans le,bounded.2.1.trans le,bounded.2.2.1.trans le,bounded.2.2.2.trans le⟩

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (left right : Value) :
    Canonical p (compute csharp p left right).value :=
  ⟨cell_canonical csharp p positive _ _ _ _,cell_canonical csharp p positive _ _ _ _,
   cell_canonical csharp p positive _ _ _ _,cell_canonical csharp p positive _ _ _ _⟩

theorem result_bits (csharp : Bool) (p : Nat) (positive : 0<p) (left right : Value) :
    Bounded p.size (compute csharp p left right).value :=
  canonical_bits p _ (result_canonical csharp p positive left right)

theorem complete_cost (csharp : Bool) (p bits : Nat) (positive : 0<p) (left right : Value)
    (hl : Bounded bits left) (hr : Bounded bits right) :
    (compute csharp p left right).work≤budget p bits := by
  have a := cell_cost csharp p bits positive left.a right.a left.b right.c hl.1 hr.1 hl.2.1 hr.2.2.1
  have b := cell_cost csharp p bits positive left.a right.b left.b right.d hl.1 hr.2.1 hl.2.1 hr.2.2.2
  have c := cell_cost csharp p bits positive left.c right.a left.d right.c hl.2.2.1 hr.1 hl.2.2.2 hr.2.2.1
  have d := cell_cost csharp p bits positive left.c right.b left.d right.d hl.2.2.1 hr.2.1 hl.2.2.2 hr.2.2.2
  change _+_+_+_+12≤_
  unfold budget
  omega

theorem cell_host_agreement (p : Nat) (positive : 0<p) (a b c d : Int) :
    cell false p a b c d=cell true p a b c d :=
  normalization_host_agreement p positive _

theorem host_agreement (p : Nat) (positive : 0<p) (left right : Value) :
    (compute false p left right).value=(compute true p left right).value := by
  apply Value.ext <;> exact cell_host_agreement p positive _ _ _ _

end Cryptopals.SEAAtkinMatrixWork
