import Mathlib.Data.List.Forall2

set_option autoImplicit false

/-! The actual fifteen-node point-operation DAG, retaining all sixteen entries. -/
namespace Cryptopals.P256TableAlgebra

structure Ops (V : Type*) where
  double : V → V
  add : V → V → V

structure Trace (V : Type*) where
  p1 : V
  p2 : V
  p3 : V
  p4 : V
  p5 : V
  p6 : V
  p7 : V
  p8 : V
  p9 : V
  p10 : V
  p11 : V
  p12 : V
  p13 : V
  p14 : V
  p15 : V
  p16 : V

def calculate {V : Type*} (ops : Ops V) (input : V) : Trace V :=
  let p1 := input
  let p2 := ops.double p1
  let p4 := ops.double p2
  let p8 := ops.double p4
  let p16 := ops.double p8
  let p3 := ops.add p2 p1
  let p5 := ops.add p4 p1
  let p9 := ops.add p8 p1
  let p6 := ops.double p3
  let p10 := ops.double p5
  let p7 := ops.add p6 p1
  let p11 := ops.add p10 p1
  let p12 := ops.double p6
  let p14 := ops.double p7
  let p13 := ops.add p12 p1
  let p15 := ops.add p14 p1
  ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16⟩

def entries {V : Type*} (trace : Trace V) : List V :=
  [trace.p1, trace.p2, trace.p3, trace.p4, trace.p5, trace.p6, trace.p7, trace.p8, trace.p9, trace.p10, trace.p11, trace.p12, trace.p13, trace.p14, trace.p15, trace.p16]

structure OpRel {V W : Type*} (R : V → W → Prop) (ops : Ops V) (other : Ops W) : Prop where
  double : ∀ a b, R a b → R (ops.double a) (other.double b)
  add : ∀ a b c d, R a c → R b d → R (ops.add a b) (other.add c d)

structure TraceRel {V W : Type*} (R : V → W → Prop) (left : Trace V) (right : Trace W) : Prop where
  p1 : R left.p1 right.p1
  p2 : R left.p2 right.p2
  p3 : R left.p3 right.p3
  p4 : R left.p4 right.p4
  p5 : R left.p5 right.p5
  p6 : R left.p6 right.p6
  p7 : R left.p7 right.p7
  p8 : R left.p8 right.p8
  p9 : R left.p9 right.p9
  p10 : R left.p10 right.p10
  p11 : R left.p11 right.p11
  p12 : R left.p12 right.p12
  p13 : R left.p13 right.p13
  p14 : R left.p14 right.p14
  p15 : R left.p15 right.p15
  p16 : R left.p16 right.p16

theorem calculate_related {V W : Type*} (R : V → W → Prop) (ops : Ops V) (other : Ops W)
    (laws : OpRel R ops other) (input : V) (otherInput : W) (related : R input otherInput) :
    TraceRel R (calculate ops input) (calculate other otherInput) := by
  let l := calculate ops input
  let r := calculate other otherInput
  have p1 : R l.p1 r.p1 := related
  have p2 : R l.p2 r.p2 := laws.double _ _ p1
  have p4 : R l.p4 r.p4 := laws.double _ _ p2
  have p8 : R l.p8 r.p8 := laws.double _ _ p4
  have p16 : R l.p16 r.p16 := laws.double _ _ p8
  have p3 : R l.p3 r.p3 := laws.add _ _ _ _ p2 p1
  have p5 : R l.p5 r.p5 := laws.add _ _ _ _ p4 p1
  have p9 : R l.p9 r.p9 := laws.add _ _ _ _ p8 p1
  have p6 : R l.p6 r.p6 := laws.double _ _ p3
  have p10 : R l.p10 r.p10 := laws.double _ _ p5
  have p7 : R l.p7 r.p7 := laws.add _ _ _ _ p6 p1
  have p11 : R l.p11 r.p11 := laws.add _ _ _ _ p10 p1
  have p12 : R l.p12 r.p12 := laws.double _ _ p6
  have p14 : R l.p14 r.p14 := laws.double _ _ p7
  have p13 : R l.p13 r.p13 := laws.add _ _ _ _ p12 p1
  have p15 : R l.p15 r.p15 := laws.add _ _ _ _ p14 p1
  exact ⟨p1, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16⟩

theorem entries_related {V W : Type*} (R : V → W → Prop) (left : Trace V) (right : Trace W)
    (related : TraceRel R left right) : List.Forall₂ R (entries left) (entries right) := by
  exact .cons related.p1 (.cons related.p2 (.cons related.p3 (.cons related.p4 (.cons related.p5 (.cons related.p6 (.cons related.p7 (.cons related.p8 (.cons related.p9 (.cons related.p10 (.cons related.p11 (.cons related.p12 (.cons related.p13 (.cons related.p14 (.cons related.p15 (.cons related.p16 (.nil))))))))))))))))

theorem entries_length {V : Type*} (trace : Trace V) : (entries trace).length = 16 := rfl

end Cryptopals.P256TableAlgebra
