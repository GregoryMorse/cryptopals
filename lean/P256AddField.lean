import P256AddRaw
import P256DoubleField

set_option autoImplicit false

/-! Seven exact per-step residue gates on the actual raw full-add trace.
They are mathematical diagnostics, not source-inserted rejection. -/
namespace Cryptopals.P256AddField

open P256PointAlgebra P256RawPointOps P256FieldPrimitives
open P256CarryFault (prime limbModulus)

structure Safe (left right : Point Nat) : Prop where
  r : (P256AddAlgebra.calculate integers left right).s1 ≤ (P256AddAlgebra.calculate integers left right).s2 + prime
  h : (P256AddAlgebra.calculate integers left right).u1 ≤ (P256AddAlgebra.calculate integers left right).u2 + prime
  v2 : (P256AddAlgebra.calculate integers left right).v + (P256AddAlgebra.calculate integers left right).v < limbModulus + prime
  xpartial : (P256AddAlgebra.calculate integers left right).v2 ≤ (P256AddAlgebra.calculate integers left right).rsqr + prime
  xout : (P256AddAlgebra.calculate integers left right).hcub ≤ (P256AddAlgebra.calculate integers left right).xpartial + prime
  delta : (P256AddAlgebra.calculate integers left right).xout ≤ (P256AddAlgebra.calculate integers left right).v + prime
  yout : (P256AddAlgebra.calculate integers left right).s1hcub ≤ (P256AddAlgebra.calculate integers left right).rtmp + prime

def safeCheck (left right : Point Nat) : Bool :=
  let n := P256AddAlgebra.calculate integers left right
  decide (n.s1 ≤ n.s2 + prime ∧
    n.u1 ≤ n.u2 + prime ∧
    n.v + n.v < limbModulus + prime ∧
    n.v2 ≤ n.rsqr + prime ∧
    n.hcub ≤ n.xpartial + prime ∧
    n.xout ≤ n.v + prime ∧
    n.s1hcub ≤ n.rtmp + prime)

theorem safe_check_exact (left right : Point Nat) : safeCheck left right = true ↔ Safe left right := by
  simp only [safeCheck, decide_eq_true_eq]
  constructor
  · rintro ⟨a, b, c, d, e, f, g⟩; exact ⟨a, b, c, d, e, f, g⟩
  · intro h; exact ⟨h.r, h.h, h.v2, h.xpartial, h.xout, h.delta, h.yout⟩

variable {F : Type*} [Field F] [CharP F prime]

theorem complete_field_trace (left right : Point Nat)
    (leftBound : left.x < limbModulus ∧ left.y < limbModulus ∧ left.z < limbModulus)
    (rightBound : right.x < limbModulus ∧ right.y < limbModulus ∧ right.z < limbModulus)
    (safe : Safe left right) :
    P256AddAlgebra.TraceRel (fun value coordinate => (decode value : F) = coordinate)
      (P256AddAlgebra.calculate integers left right)
      (P256AddAlgebra.calculate P256DoubleField.field (P256DoubleField.decoded left) (P256DoubleField.decoded right)) := by
  let n := P256AddAlgebra.calculate integers left right
  let f := P256AddAlgebra.calculate (P256DoubleField.field (F := F)) (P256DoubleField.decoded left) (P256DoubleField.decoded right)
  have bounds := P256AddRaw.every_raw_value_bounded left right leftBound rightBound
  have z2sqr : (decode n.z2sqr : F) = f.z2sqr := by
    change decode (multiply right.z right.z) = (decode right.z) ^ 2
    rw [decode_square _ rightBound.2.2]
  have z2cub : (decode n.z2cub : F) = f.z2cub := by
    change decode (multiply n.z2sqr right.z) = (f.z2sqr) * (decode right.z)
    rw [decode_multiply _ _ bounds.z2sqr.2 rightBound.2.2, z2sqr]
  have s1 : (decode n.s1 : F) = f.s1 := by
    change decode (multiply n.z2cub left.y) = (f.z2cub) * (decode left.y)
    rw [decode_multiply _ _ bounds.z2cub.2 leftBound.2.1, z2cub]
  have z1sqr : (decode n.z1sqr : F) = f.z1sqr := by
    change decode (multiply left.z left.z) = (decode left.z) ^ 2
    rw [decode_square _ leftBound.2.2]
  have z1cub : (decode n.z1cub : F) = f.z1cub := by
    change decode (multiply n.z1sqr left.z) = (f.z1sqr) * (decode left.z)
    rw [decode_multiply _ _ bounds.z1sqr.2 leftBound.2.2, z1sqr]
  have s2 : (decode n.s2 : F) = f.s2 := by
    change decode (multiply n.z1cub right.y) = (f.z1cub) * (decode right.y)
    rw [decode_multiply _ _ bounds.z1cub.2 rightBound.2.1, z1cub]
  have r : (decode n.r : F) = f.r := by
    change decode (P256RawSubtraction.rawValue n.s2 n.s1) = (f.s2) - (f.s1)
    rw [decode_subtract _ _ safe.r, s2, s1]
  have u1 : (decode n.u1 : F) = f.u1 := by
    change decode (multiply n.z2sqr left.x) = (f.z2sqr) * (decode left.x)
    rw [decode_multiply _ _ bounds.z2sqr.2 leftBound.1, z2sqr]
  have u2 : (decode n.u2 : F) = f.u2 := by
    change decode (multiply n.z1sqr right.x) = (f.z1sqr) * (decode right.x)
    rw [decode_multiply _ _ bounds.z1sqr.2 rightBound.1, z1sqr]
  have h : (decode n.h : F) = f.h := by
    change decode (P256RawSubtraction.rawValue n.u2 n.u1) = (f.u2) - (f.u1)
    rw [decode_subtract _ _ safe.h, u2, u1]
  have rsqr : (decode n.rsqr : F) = f.rsqr := by
    change decode (multiply n.r n.r) = (f.r) ^ 2
    rw [decode_square _ bounds.r.2, r]
  have hsqr : (decode n.hsqr : F) = f.hsqr := by
    change decode (multiply n.h n.h) = (f.h) ^ 2
    rw [decode_square _ bounds.h.2, h]
  have hcub : (decode n.hcub : F) = f.hcub := by
    change decode (multiply n.hsqr n.h) = (f.hsqr) * (f.h)
    rw [decode_multiply _ _ bounds.hsqr.2 bounds.h.2, hsqr, h]
  have s1hcub : (decode n.s1hcub : F) = f.s1hcub := by
    change decode (multiply n.hcub n.s1) = (f.hcub) * (f.s1)
    rw [decode_multiply _ _ bounds.hcub.2 bounds.s1.2, hcub, s1]
  have z12 : (decode n.z12 : F) = f.z12 := by
    change decode (multiply left.z right.z) = (decode left.z) * (decode right.z)
    rw [decode_multiply _ _ leftBound.2.2 rightBound.2.2]
  have zout : (decode n.zout : F) = f.zout := by
    change decode (multiply n.z12 n.h) = (f.z12) * (f.h)
    rw [decode_multiply _ _ bounds.z12.2 bounds.h.2, z12, h]
  have v : (decode n.v : F) = f.v := by
    change decode (multiply n.hsqr n.u1) = (f.hsqr) * (f.u1)
    rw [decode_multiply _ _ bounds.hsqr.2 bounds.u1.2, hsqr, u1]
  have v2 : (decode n.v2 : F) = f.v2 := by
    change decode (P256RawAddition.addValue n.v n.v) = (f.v) + (f.v)
    rw [decode_double _ safe.v2, v]
  have xpartial : (decode n.xpartial : F) = f.xpartial := by
    change decode (P256RawSubtraction.rawValue n.rsqr n.v2) = (f.rsqr) - (f.v2)
    rw [decode_subtract _ _ safe.xpartial, rsqr, v2]
  have xout : (decode n.xout : F) = f.xout := by
    change decode (P256RawSubtraction.rawValue n.xpartial n.hcub) = (f.xpartial) - (f.hcub)
    rw [decode_subtract _ _ safe.xout, xpartial, hcub]
  have delta : (decode n.delta : F) = f.delta := by
    change decode (P256RawSubtraction.rawValue n.v n.xout) = (f.v) - (f.xout)
    rw [decode_subtract _ _ safe.delta, v, xout]
  have rtmp : (decode n.rtmp : F) = f.rtmp := by
    change decode (multiply n.delta n.r) = (f.delta) * (f.r)
    rw [decode_multiply _ _ bounds.delta.2 bounds.r.2, delta, r]
  have yout : (decode n.yout : F) = f.yout := by
    change decode (P256RawSubtraction.rawValue n.rtmp n.s1hcub) = (f.rtmp) - (f.s1hcub)
    rw [decode_subtract _ _ safe.yout, rtmp, s1hcub]
  exact ⟨z2sqr, z2cub, s1, z1sqr, z1cub, s2, r, u1, u2, h, rsqr, hsqr, hcub, s1hcub, z12, zout, v, v2, xpartial, xout, delta, rtmp, yout⟩

theorem complete_field_output (left right : Point Nat)
    (leftBound : left.x < limbModulus ∧ left.y < limbModulus ∧ left.z < limbModulus)
    (rightBound : right.x < limbModulus ∧ right.y < limbModulus ∧ right.z < limbModulus) (safe : Safe left right) :
    PointRel (fun value coordinate => (decode value : F) = coordinate)
      (P256AddAlgebra.result (P256AddAlgebra.calculate integers left right))
      (P256AddAlgebra.result (P256AddAlgebra.calculate P256DoubleField.field (P256DoubleField.decoded left) (P256DoubleField.decoded right))) :=
  P256AddAlgebra.result_related _ _ _ (complete_field_trace left right leftBound rightBound safe)

end Cryptopals.P256AddField
