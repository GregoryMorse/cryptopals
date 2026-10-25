import P256PointAlgebra

set_option autoImplicit false

/-! All twenty-three ordered arithmetic nodes in the full-add body.
Regeneration: python scripts/generate_p256_add_algebra.py. -/
namespace Cryptopals.P256AddAlgebra

open P256PointAlgebra

structure Trace (V : Type*) where
  z2sqr : V
  z2cub : V
  s1 : V
  z1sqr : V
  z1cub : V
  s2 : V
  r : V
  u1 : V
  u2 : V
  h : V
  rsqr : V
  hsqr : V
  hcub : V
  s1hcub : V
  z12 : V
  zout : V
  v : V
  v2 : V
  xpartial : V
  xout : V
  delta : V
  rtmp : V
  yout : V

def calculate {V : Type*} (ops : Ops V) (left right : Point V) : Trace V :=
  let z2sqr := ops.square right.z
  let z2cub := ops.multiply z2sqr right.z
  let s1 := ops.multiply z2cub left.y
  let z1sqr := ops.square left.z
  let z1cub := ops.multiply z1sqr left.z
  let s2 := ops.multiply z1cub right.y
  let r := ops.subtract s2 s1
  let u1 := ops.multiply z2sqr left.x
  let u2 := ops.multiply z1sqr right.x
  let h := ops.subtract u2 u1
  let rsqr := ops.square r
  let hsqr := ops.square h
  let hcub := ops.multiply hsqr h
  let s1hcub := ops.multiply hcub s1
  let z12 := ops.multiply left.z right.z
  let zout := ops.multiply z12 h
  let v := ops.multiply hsqr u1
  let v2 := ops.double v
  let xpartial := ops.subtract rsqr v2
  let xout := ops.subtract xpartial hcub
  let delta := ops.subtract v xout
  let rtmp := ops.multiply delta r
  let yout := ops.subtract rtmp s1hcub
  ⟨z2sqr, z2cub, s1, z1sqr, z1cub, s2, r, u1, u2, h, rsqr, hsqr, hcub, s1hcub, z12, zout, v, v2, xpartial, xout, delta, rtmp, yout⟩

def result {V : Type*} (trace : Trace V) : Point V := ⟨trace.xout, trace.yout, trace.zout⟩

structure TraceRel {V W : Type*} (relation : V → W → Prop) (left : Trace V) (right : Trace W) : Prop where
  z2sqr : relation left.z2sqr right.z2sqr
  z2cub : relation left.z2cub right.z2cub
  s1 : relation left.s1 right.s1
  z1sqr : relation left.z1sqr right.z1sqr
  z1cub : relation left.z1cub right.z1cub
  s2 : relation left.s2 right.s2
  r : relation left.r right.r
  u1 : relation left.u1 right.u1
  u2 : relation left.u2 right.u2
  h : relation left.h right.h
  rsqr : relation left.rsqr right.rsqr
  hsqr : relation left.hsqr right.hsqr
  hcub : relation left.hcub right.hcub
  s1hcub : relation left.s1hcub right.s1hcub
  z12 : relation left.z12 right.z12
  zout : relation left.zout right.zout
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
  have z2sqr : relation a.z2sqr b.z2sqr := laws.square _ _ rightRel.2.2
  have z2cub : relation a.z2cub b.z2cub := laws.multiply _ _ _ _ z2sqr rightRel.2.2
  have s1 : relation a.s1 b.s1 := laws.multiply _ _ _ _ z2cub leftRel.2.1
  have z1sqr : relation a.z1sqr b.z1sqr := laws.square _ _ leftRel.2.2
  have z1cub : relation a.z1cub b.z1cub := laws.multiply _ _ _ _ z1sqr leftRel.2.2
  have s2 : relation a.s2 b.s2 := laws.multiply _ _ _ _ z1cub rightRel.2.1
  have r : relation a.r b.r := laws.subtract _ _ _ _ s2 s1
  have u1 : relation a.u1 b.u1 := laws.multiply _ _ _ _ z2sqr leftRel.1
  have u2 : relation a.u2 b.u2 := laws.multiply _ _ _ _ z1sqr rightRel.1
  have h : relation a.h b.h := laws.subtract _ _ _ _ u2 u1
  have rsqr : relation a.rsqr b.rsqr := laws.square _ _ r
  have hsqr : relation a.hsqr b.hsqr := laws.square _ _ h
  have hcub : relation a.hcub b.hcub := laws.multiply _ _ _ _ hsqr h
  have s1hcub : relation a.s1hcub b.s1hcub := laws.multiply _ _ _ _ hcub s1
  have z12 : relation a.z12 b.z12 := laws.multiply _ _ _ _ leftRel.2.2 rightRel.2.2
  have zout : relation a.zout b.zout := laws.multiply _ _ _ _ z12 h
  have v : relation a.v b.v := laws.multiply _ _ _ _ hsqr u1
  have v2 : relation a.v2 b.v2 := laws.double _ _ v
  have xpartial : relation a.xpartial b.xpartial := laws.subtract _ _ _ _ rsqr v2
  have xout : relation a.xout b.xout := laws.subtract _ _ _ _ xpartial hcub
  have delta : relation a.delta b.delta := laws.subtract _ _ _ _ v xout
  have rtmp : relation a.rtmp b.rtmp := laws.multiply _ _ _ _ delta r
  have yout : relation a.yout b.yout := laws.subtract _ _ _ _ rtmp s1hcub
  exact ⟨z2sqr, z2cub, s1, z1sqr, z1cub, s2, r, u1, u2, h, rsqr, hsqr, hcub, s1hcub, z12, zout, v, v2, xpartial, xout, delta, rtmp, yout⟩

theorem result_related {V W : Type*} (relation : V → W → Prop) (left : Trace V) (right : Trace W)
    (related : TraceRel relation left right) : PointRel relation (result left) (result right) :=
  ⟨related.xout, related.yout, related.zout⟩

end Cryptopals.P256AddAlgebra
