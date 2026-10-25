import Mathlib.Data.Nat.Basic

set_option autoImplicit false

/-! The ordered arithmetic of the historical a=-3 Jacobian double.
The same nineteen-node program is instantiated with literal word routines,
raw integers and field operations; no canonicalization is built into it. -/
namespace Cryptopals.P256PointAlgebra

structure Point (V : Type*) where
  x : V
  y : V
  z : V

theorem point_ext {V : Type*} (left right : Point V) (x : left.x = right.x) (y : left.y = right.y) (z : left.z = right.z) : left = right := by
  cases left
  cases right
  cases x
  cases y
  cases z
  rfl

structure Ops (V : Type*) where
  multiply : V → V → V
  square : V → V
  add : V → V → V
  double : V → V
  subtract : V → V → V
  half : V → V

structure Trace (V : Type*) where
  z2 : V
  mplus : V
  zy : V
  zout : V
  mminus : V
  m0 : V
  m2 : V
  m : V
  y2 : V
  s0 : V
  yfour : V
  yhalf : V
  s : V
  s2 : V
  msq : V
  xout : V
  delta : V
  ytmp : V
  yout : V

def calculate {V : Type*} (ops : Ops V) (input : Point V) : Trace V :=
  let z2 := ops.square input.z
  let mplus := ops.add z2 input.x
  let zy := ops.multiply input.z input.y
  let zout := ops.double zy
  let mminus := ops.subtract input.x z2
  let m0 := ops.multiply mminus mplus
  let m2 := ops.double m0
  let m := ops.add m0 m2
  let y2 := ops.double input.y
  let s0 := ops.square y2
  let yfour := ops.square s0
  let yhalf := ops.half yfour
  let s := ops.multiply input.x s0
  let s2 := ops.double s
  let msq := ops.square m
  let xout := ops.subtract msq s2
  let delta := ops.subtract s xout
  let ytmp := ops.multiply delta m
  let yout := ops.subtract ytmp yhalf
  ⟨z2, mplus, zy, zout, mminus, m0, m2, m, y2, s0, yfour, yhalf, s, s2, msq, xout, delta, ytmp, yout⟩

def result {V : Type*} (trace : Trace V) : Point V := ⟨trace.xout, trace.yout, trace.zout⟩

def PointRel {V W : Type*} (relation : V → W → Prop) (left : Point V) (right : Point W) : Prop :=
  relation left.x right.x ∧ relation left.y right.y ∧ relation left.z right.z

structure TraceRel {V W : Type*} (relation : V → W → Prop) (left : Trace V) (right : Trace W) : Prop where
  z2 : relation left.z2 right.z2
  mplus : relation left.mplus right.mplus
  zy : relation left.zy right.zy
  zout : relation left.zout right.zout
  mminus : relation left.mminus right.mminus
  m0 : relation left.m0 right.m0
  m2 : relation left.m2 right.m2
  m : relation left.m right.m
  y2 : relation left.y2 right.y2
  s0 : relation left.s0 right.s0
  yfour : relation left.yfour right.yfour
  yhalf : relation left.yhalf right.yhalf
  s : relation left.s right.s
  s2 : relation left.s2 right.s2
  msq : relation left.msq right.msq
  xout : relation left.xout right.xout
  delta : relation left.delta right.delta
  ytmp : relation left.ytmp right.ytmp
  yout : relation left.yout right.yout

structure OpRel {V W : Type*} (relation : V → W → Prop) (left : Ops V) (right : Ops W) : Prop where
  multiply : ∀ a b c d, relation a c → relation b d → relation (left.multiply a b) (right.multiply c d)
  square : ∀ a b, relation a b → relation (left.square a) (right.square b)
  add : ∀ a b c d, relation a c → relation b d → relation (left.add a b) (right.add c d)
  double : ∀ a b, relation a b → relation (left.double a) (right.double b)
  subtract : ∀ a b c d, relation a c → relation b d → relation (left.subtract a b) (right.subtract c d)
  half : ∀ a b, relation a b → relation (left.half a) (right.half b)

theorem calculate_related {V W : Type*} (relation : V → W → Prop) (left : Ops V) (right : Ops W)
    (laws : OpRel relation left right) (input : Point V) (other : Point W) (related : PointRel relation input other) :
    TraceRel relation (calculate left input) (calculate right other) := by
  let l := calculate left input
  let r := calculate right other
  have z2 : relation l.z2 r.z2 := laws.square _ _ related.2.2
  have mplus : relation l.mplus r.mplus := laws.add _ _ _ _ z2 related.1
  have zy : relation l.zy r.zy := laws.multiply _ _ _ _ related.2.2 related.2.1
  have zout : relation l.zout r.zout := laws.double _ _ zy
  have mminus : relation l.mminus r.mminus := laws.subtract _ _ _ _ related.1 z2
  have m0 : relation l.m0 r.m0 := laws.multiply _ _ _ _ mminus mplus
  have m2 : relation l.m2 r.m2 := laws.double _ _ m0
  have m : relation l.m r.m := laws.add _ _ _ _ m0 m2
  have y2 : relation l.y2 r.y2 := laws.double _ _ related.2.1
  have s0 : relation l.s0 r.s0 := laws.square _ _ y2
  have yfour : relation l.yfour r.yfour := laws.square _ _ s0
  have yhalf : relation l.yhalf r.yhalf := laws.half _ _ yfour
  have s : relation l.s r.s := laws.multiply _ _ _ _ related.1 s0
  have s2 : relation l.s2 r.s2 := laws.double _ _ s
  have msq : relation l.msq r.msq := laws.square _ _ m
  have xout : relation l.xout r.xout := laws.subtract _ _ _ _ msq s2
  have delta : relation l.delta r.delta := laws.subtract _ _ _ _ s xout
  have ytmp : relation l.ytmp r.ytmp := laws.multiply _ _ _ _ delta m
  have yout : relation l.yout r.yout := laws.subtract _ _ _ _ ytmp yhalf
  exact ⟨z2, mplus, zy, zout, mminus, m0, m2, m, y2, s0, yfour, yhalf, s, s2, msq, xout, delta, ytmp, yout⟩

theorem result_related {V W : Type*} (relation : V → W → Prop) (left : Trace V) (right : Trace W)
    (related : TraceRel relation left right) : PointRel relation (result left) (result right) :=
  ⟨related.xout, related.yout, related.zout⟩

end Cryptopals.P256PointAlgebra
