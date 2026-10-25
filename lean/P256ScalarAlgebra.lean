import P256WindowBooth

set_option autoImplicit false

/-! The exact five-double, lookup, sign, full-add and two-copy caller DAG.
Every intermediate is retained, including results that a copy bypasses. -/
namespace Cryptopals.P256ScalarAlgebra

structure Ops (V : Type*) where
  double : V → V
  add : V → V → V
  select : Nat → V
  negate : V → Nat → V
  move : V → V → Nat → V

structure Trace (V : Type*) where
  d1 : V
  d2 : V
  d3 : V
  d4 : V
  d5 : V
  selected : V
  signed : V
  added : V
  kept : V
  output : V

def calculate {V : Type*} (ops : Ops V) (point : V) (magnitude sign zeroFlag : Nat) : Trace V :=
  let d1 := ops.double point
  let d2 := ops.double d1
  let d3 := ops.double d2
  let d4 := ops.double d3
  let d5 := ops.double d4
  let selected := ops.select magnitude
  let signed := ops.negate selected sign
  let added := ops.add d5 signed
  let kept := ops.move added d5 magnitude
  let output := ops.move kept signed zeroFlag
  ⟨d1, d2, d3, d4, d5, selected, signed, added, kept, output⟩

structure OpRel {V W : Type*} (R : V → W → Prop) (left : Ops V) (right : Ops W) : Prop where
  double : ∀ a b, R a b → R (left.double a) (right.double b)
  add : ∀ a b c d, R a c → R b d → R (left.add a b) (right.add c d)
  select : ∀ index, R (left.select index) (right.select index)
  negate : ∀ a b sign, R a b → R (left.negate a sign) (right.negate b sign)
  move : ∀ a b c d condition, R a c → R b d → R (left.move a b condition) (right.move c d condition)

structure TraceRel {V W : Type*} (R : V → W → Prop) (left : Trace V) (right : Trace W) : Prop where
  d1 : R left.d1 right.d1
  d2 : R left.d2 right.d2
  d3 : R left.d3 right.d3
  d4 : R left.d4 right.d4
  d5 : R left.d5 right.d5
  selected : R left.selected right.selected
  signed : R left.signed right.signed
  added : R left.added right.added
  kept : R left.kept right.kept
  output : R left.output right.output

theorem calculate_related {V W : Type*} (R : V → W → Prop) (left : Ops V) (right : Ops W)
    (laws : OpRel R left right) (a : V) (b : W) (related : R a b) (magnitude sign zeroFlag : Nat) :
    TraceRel R (calculate left a magnitude sign zeroFlag) (calculate right b magnitude sign zeroFlag) := by
  let l := calculate left a magnitude sign zeroFlag
  let r := calculate right b magnitude sign zeroFlag
  have d1 : R l.d1 r.d1 := laws.double a b related
  have d2 : R l.d2 r.d2 := laws.double _ _ d1
  have d3 : R l.d3 r.d3 := laws.double _ _ d2
  have d4 : R l.d4 r.d4 := laws.double _ _ d3
  have d5 : R l.d5 r.d5 := laws.double _ _ d4
  have selected : R l.selected r.selected := laws.select magnitude
  have signed : R l.signed r.signed := laws.negate _ _ sign selected
  have added : R l.added r.added := laws.add _ _ _ _ d5 signed
  have kept : R l.kept r.kept := laws.move _ _ _ _ magnitude added d5
  have output : R l.output r.output := laws.move _ _ _ _ zeroFlag kept signed
  exact ⟨d1, d2, d3, d4, d5, selected, signed, added, kept, output⟩

def entries {V : Type*} (trace : Trace V) : List V :=
  [trace.d1, trace.d2, trace.d3, trace.d4, trace.d5, trace.selected, trace.signed, trace.added, trace.kept, trace.output]

theorem entries_related {V W : Type*} (R : V → W → Prop) (left : Trace V) (right : Trace W) (related : TraceRel R left right) :
    List.Forall₂ R (entries left) (entries right) := by
  exact .cons related.d1 (.cons related.d2 (.cons related.d3 (.cons related.d4 (.cons related.d5
    (.cons related.selected (.cons related.signed (.cons related.added (.cons related.kept (.cons related.output .nil)))))))))

theorem trace_length {V : Type*} (trace : Trace V) : (entries trace).length = 10 := rfl

end Cryptopals.P256ScalarAlgebra
