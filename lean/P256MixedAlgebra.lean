import P256PointAlgebra

set_option autoImplicit false

/-! All eighteen ordered arithmetic nodes in the mixed-add body.
Regeneration: python scripts/generate_p256_mixed_algebra.py. -/
namespace Cryptopals.P256MixedAlgebra

open P256PointAlgebra

structure Trace (V : Type*) where
  z1sqr : V
  u2 : V
  h : V
  zout : V
  z1cub : V
  s2 : V
  r : V
  rsqr : V
  hsqr : V
  hcub : V
  s1hcub : V
  v : V
  v2 : V
  xpartial : V
  xout : V
  delta : V
  rtmp : V
  yout : V

def calculate {V : Type*} (ops : Ops V) (left right : Point V) : Trace V :=
  let z1sqr := ops.square left.z
  let u2 := ops.multiply z1sqr right.x
  let h := ops.subtract u2 left.x
  let zout := ops.multiply h left.z
  let z1cub := ops.multiply z1sqr left.z
  let s2 := ops.multiply z1cub right.y
  let r := ops.subtract s2 left.y
  let rsqr := ops.square r
  let hsqr := ops.square h
  let hcub := ops.multiply hsqr h
  let s1hcub := ops.multiply hcub left.y
  let v := ops.multiply left.x hsqr
  let v2 := ops.double v
  let xpartial := ops.subtract rsqr v2
  let xout := ops.subtract xpartial hcub
  let delta := ops.subtract v xout
  let rtmp := ops.multiply delta r
  let yout := ops.subtract rtmp s1hcub
  ⟨z1sqr, u2, h, zout, z1cub, s2, r, rsqr, hsqr, hcub, s1hcub, v, v2, xpartial, xout, delta, rtmp, yout⟩

def result {V : Type*} (trace : Trace V) : Point V := ⟨trace.xout, trace.yout, trace.zout⟩

structure TraceRel {V W : Type*} (relation : V → W → Prop) (left : Trace V) (right : Trace W) : Prop where
  z1sqr : relation left.z1sqr right.z1sqr
  u2 : relation left.u2 right.u2
  h : relation left.h right.h
  zout : relation left.zout right.zout
  z1cub : relation left.z1cub right.z1cub
  s2 : relation left.s2 right.s2
  r : relation left.r right.r
  rsqr : relation left.rsqr right.rsqr
  hsqr : relation left.hsqr right.hsqr
  hcub : relation left.hcub right.hcub
  s1hcub : relation left.s1hcub right.s1hcub
  v : relation left.v right.v
  v2 : relation left.v2 right.v2
  xpartial : relation left.xpartial right.xpartial
  xout : relation left.xout right.xout
  delta : relation left.delta right.delta
  rtmp : relation left.rtmp right.rtmp
  yout : relation left.yout right.yout

theorem calculate_related {V W : Type*} (relation : V → W → Prop) (ops : Ops V) (other : Ops W)
    (laws : OpRel relation ops other) (left right : Point V) (otherLeft otherRight : Point W)
    (leftRel : PointRel relation left otherLeft) (rightRel : PointRel relation right otherRight) :
    TraceRel relation (calculate ops left right) (calculate other otherLeft otherRight) := by
  let a := calculate ops left right
  let b := calculate other otherLeft otherRight
  have z1sqr : relation a.z1sqr b.z1sqr := laws.square _ _ leftRel.2.2
  have u2 : relation a.u2 b.u2 := laws.multiply _ _ _ _ z1sqr rightRel.1
  have h : relation a.h b.h := laws.subtract _ _ _ _ u2 leftRel.1
  have zout : relation a.zout b.zout := laws.multiply _ _ _ _ h leftRel.2.2
  have z1cub : relation a.z1cub b.z1cub := laws.multiply _ _ _ _ z1sqr leftRel.2.2
  have s2 : relation a.s2 b.s2 := laws.multiply _ _ _ _ z1cub rightRel.2.1
  have r : relation a.r b.r := laws.subtract _ _ _ _ s2 leftRel.2.1
  have rsqr : relation a.rsqr b.rsqr := laws.square _ _ r
  have hsqr : relation a.hsqr b.hsqr := laws.square _ _ h
  have hcub : relation a.hcub b.hcub := laws.multiply _ _ _ _ hsqr h
  have s1hcub : relation a.s1hcub b.s1hcub := laws.multiply _ _ _ _ hcub leftRel.2.1
  have v : relation a.v b.v := laws.multiply _ _ _ _ leftRel.1 hsqr
  have v2 : relation a.v2 b.v2 := laws.double _ _ v
  have xpartial : relation a.xpartial b.xpartial := laws.subtract _ _ _ _ rsqr v2
  have xout : relation a.xout b.xout := laws.subtract _ _ _ _ xpartial hcub
  have delta : relation a.delta b.delta := laws.subtract _ _ _ _ v xout
  have rtmp : relation a.rtmp b.rtmp := laws.multiply _ _ _ _ delta r
  have yout : relation a.yout b.yout := laws.subtract _ _ _ _ rtmp s1hcub
  exact ⟨z1sqr, u2, h, zout, z1cub, s2, r, rsqr, hsqr, hcub, s1hcub, v, v2, xpartial, xout, delta, rtmp, yout⟩

theorem result_related {V W : Type*} (relation : V → W → Prop) (left : Trace V) (right : Trace W)
    (related : TraceRel relation left right) : PointRel relation (result left) (result right) :=
  ⟨related.xout, related.yout, related.zout⟩

end Cryptopals.P256MixedAlgebra
