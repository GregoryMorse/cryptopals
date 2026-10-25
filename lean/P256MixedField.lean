import P256MixedRaw
import P256DoubleField

set_option autoImplicit false

/-! Seven exact per-step residue gates on the actual raw mixed-add trace.
They are mathematical diagnostics, not source-inserted rejection. -/
namespace Cryptopals.P256MixedField

open P256PointAlgebra P256RawPointOps P256FieldPrimitives
open P256CarryFault (prime limbModulus)

structure Safe (left right : Point Nat) : Prop where
  h : left.x ≤ (P256MixedAlgebra.calculate integers left right).u2 + prime
  r : left.y ≤ (P256MixedAlgebra.calculate integers left right).s2 + prime
  v2 : (P256MixedAlgebra.calculate integers left right).v + (P256MixedAlgebra.calculate integers left right).v < limbModulus + prime
  xpartial : (P256MixedAlgebra.calculate integers left right).v2 ≤ (P256MixedAlgebra.calculate integers left right).rsqr + prime
  xout : (P256MixedAlgebra.calculate integers left right).hcub ≤ (P256MixedAlgebra.calculate integers left right).xpartial + prime
  delta : (P256MixedAlgebra.calculate integers left right).xout ≤ (P256MixedAlgebra.calculate integers left right).v + prime
  yout : (P256MixedAlgebra.calculate integers left right).s1hcub ≤ (P256MixedAlgebra.calculate integers left right).rtmp + prime

def safeCheck (left right : Point Nat) : Bool :=
  let n := P256MixedAlgebra.calculate integers left right
  decide (left.x ≤ n.u2 + prime ∧
    left.y ≤ n.s2 + prime ∧
    n.v + n.v < limbModulus + prime ∧
    n.v2 ≤ n.rsqr + prime ∧
    n.hcub ≤ n.xpartial + prime ∧
    n.xout ≤ n.v + prime ∧
    n.s1hcub ≤ n.rtmp + prime)

theorem safe_check_exact (left right : Point Nat) : safeCheck left right = true ↔ Safe left right := by
  simp only [safeCheck, decide_eq_true_eq]
  constructor
  · rintro ⟨a, b, c, d, e, f, g⟩; exact ⟨a, b, c, d, e, f, g⟩
  · intro h; exact ⟨h.h, h.r, h.v2, h.xpartial, h.xout, h.delta, h.yout⟩

variable {F : Type*} [Field F] [CharP F prime]

theorem complete_field_trace (left right : Point Nat)
    (leftBound : left.x < limbModulus ∧ left.y < limbModulus ∧ left.z < limbModulus)
    (rightBound : right.x < limbModulus ∧ right.y < limbModulus ∧ right.z < limbModulus)
    (safe : Safe left right) :
    P256MixedAlgebra.TraceRel (fun value coordinate => (decode value : F) = coordinate)
      (P256MixedAlgebra.calculate integers left right)
      (P256MixedAlgebra.calculate P256DoubleField.field (P256DoubleField.decoded left) (P256DoubleField.decoded right)) := by
  let n := P256MixedAlgebra.calculate integers left right
  let f := P256MixedAlgebra.calculate (P256DoubleField.field (F := F)) (P256DoubleField.decoded left) (P256DoubleField.decoded right)
  have bounds := P256MixedRaw.every_raw_value_bounded left right leftBound rightBound
  have z1sqr : (decode n.z1sqr : F) = f.z1sqr := by
    change decode (multiply left.z left.z) = (decode left.z) ^ 2
    rw [decode_square _ leftBound.2.2]
  have u2 : (decode n.u2 : F) = f.u2 := by
    change decode (multiply n.z1sqr right.x) = (f.z1sqr) * (decode right.x)
    rw [decode_multiply _ _ bounds.z1sqr.2 rightBound.1, z1sqr]
  have h : (decode n.h : F) = f.h := by
    change decode (P256RawSubtraction.rawValue n.u2 left.x) = (f.u2) - (decode left.x)
    rw [decode_subtract _ _ safe.h, u2]
  have zout : (decode n.zout : F) = f.zout := by
    change decode (multiply n.h left.z) = (f.h) * (decode left.z)
    rw [decode_multiply _ _ bounds.h.2 leftBound.2.2, h]
  have z1cub : (decode n.z1cub : F) = f.z1cub := by
    change decode (multiply n.z1sqr left.z) = (f.z1sqr) * (decode left.z)
    rw [decode_multiply _ _ bounds.z1sqr.2 leftBound.2.2, z1sqr]
  have s2 : (decode n.s2 : F) = f.s2 := by
    change decode (multiply n.z1cub right.y) = (f.z1cub) * (decode right.y)
    rw [decode_multiply _ _ bounds.z1cub.2 rightBound.2.1, z1cub]
  have r : (decode n.r : F) = f.r := by
    change decode (P256RawSubtraction.rawValue n.s2 left.y) = (f.s2) - (decode left.y)
    rw [decode_subtract _ _ safe.r, s2]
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
    change decode (multiply n.hcub left.y) = (f.hcub) * (decode left.y)
    rw [decode_multiply _ _ bounds.hcub.2 leftBound.2.1, hcub]
  have v : (decode n.v : F) = f.v := by
    change decode (multiply left.x n.hsqr) = (decode left.x) * (f.hsqr)
    rw [decode_multiply _ _ leftBound.1 bounds.hsqr.2, hsqr]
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
  exact ⟨z1sqr, u2, h, zout, z1cub, s2, r, rsqr, hsqr, hcub, s1hcub, v, v2, xpartial, xout, delta, rtmp, yout⟩

theorem complete_field_output (left right : Point Nat)
    (leftBound : left.x < limbModulus ∧ left.y < limbModulus ∧ left.z < limbModulus)
    (rightBound : right.x < limbModulus ∧ right.y < limbModulus ∧ right.z < limbModulus) (safe : Safe left right) :
    PointRel (fun value coordinate => (decode value : F) = coordinate)
      (P256MixedAlgebra.result (P256MixedAlgebra.calculate integers left right))
      (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256DoubleField.field (P256DoubleField.decoded left) (P256DoubleField.decoded right))) :=
  P256MixedAlgebra.result_related _ _ _ (complete_field_trace left right leftBound rightBound safe)

end Cryptopals.P256MixedField
