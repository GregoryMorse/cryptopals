import P256FieldPrimitives

set_option autoImplicit false

/-! The ten exact range gates for the reached historical doubling trace.
All Montgomery multiplication/square bounds are derived; halving requires
no canonical input. No successful group result is a premise. -/
namespace Cryptopals.P256DoubleField

open P256PointAlgebra P256RawPointOps P256FieldPrimitives
open P256CarryFault (prime limbModulus)

structure Safe (input : Point Nat) : Prop where
  mplus : (calculate integers input).z2 + input.x < limbModulus + prime
  zout : (calculate integers input).zy + (calculate integers input).zy < limbModulus + prime
  mminus : (calculate integers input).z2 ≤ input.x + prime
  m2 : (calculate integers input).m0 + (calculate integers input).m0 < limbModulus + prime
  m : (calculate integers input).m0 + (calculate integers input).m2 < limbModulus + prime
  y2 : input.y + input.y < limbModulus + prime
  s2 : (calculate integers input).s + (calculate integers input).s < limbModulus + prime
  xout : (calculate integers input).s2 ≤ (calculate integers input).msq + prime
  delta : (calculate integers input).xout ≤ (calculate integers input).s + prime
  yout : (calculate integers input).yhalf ≤ (calculate integers input).ytmp + prime

def safeCheck (input : Point Nat) : Bool :=
  let t := calculate integers input
  decide (t.z2 + input.x < limbModulus + prime ∧ t.zy + t.zy < limbModulus + prime ∧
    t.z2 ≤ input.x + prime ∧ t.m0 + t.m0 < limbModulus + prime ∧
    t.m0 + t.m2 < limbModulus + prime ∧ input.y + input.y < limbModulus + prime ∧
    t.s + t.s < limbModulus + prime ∧ t.s2 ≤ t.msq + prime ∧
    t.xout ≤ t.s + prime ∧ t.yhalf ≤ t.ytmp + prime)

theorem safe_check_exact (input : Point Nat) : safeCheck input = true ↔ Safe input := by
  simp only [safeCheck, decide_eq_true_eq]
  constructor
  · rintro ⟨a, b, c, d, e, f, g, h, i, j⟩
    exact ⟨a, b, c, d, e, f, g, h, i, j⟩
  · intro h
    exact ⟨h.mplus, h.zout, h.mminus, h.m2, h.m, h.y2, h.s2, h.xout, h.delta, h.yout⟩

variable {F : Type*} [Field F] [CharP F prime]

def field : Ops F := ⟨(· * ·), (· ^ 2), (· + ·), (fun x => x + x), (· - ·), (· / 2)⟩

def decoded (input : Point Nat) : Point F := ⟨decode input.x, decode input.y, decode input.z⟩

theorem complete_field_trace (input : Point Nat)
    (within : input.x < limbModulus ∧ input.y < limbModulus ∧ input.z < limbModulus) (safe : Safe input) :
    TraceRel (fun value coordinate => (decode value : F) = coordinate)
      (calculate integers input) (calculate field (decoded input)) := by
  let n := calculate integers input
  let f := calculate (field (F := F)) (decoded input)
  have bounds := every_raw_value_bounded input within
  have z2 : (decode n.z2 : F) = f.z2 := decode_square input.z within.2.2
  have mplus : (decode n.mplus : F) = f.mplus := by
    change decode (P256RawAddition.addValue n.z2 input.x) = f.z2 + decode input.x
    rw [decode_add _ _ safe.mplus, z2]
  have zy : (decode n.zy : F) = f.zy := decode_multiply input.z input.y within.2.2 within.2.1
  have zout : (decode n.zout : F) = f.zout := by
    change decode (P256RawAddition.addValue n.zy n.zy) = f.zy + f.zy
    rw [decode_double _ safe.zout, zy]
  have mminus : (decode n.mminus : F) = f.mminus := by
    change decode (P256RawSubtraction.rawValue input.x n.z2) = decode input.x - f.z2
    rw [decode_subtract _ _ safe.mminus, z2]
  have m0 : (decode n.m0 : F) = f.m0 := by
    change decode (multiply n.mminus n.mplus) = f.mminus * f.mplus
    rw [decode_multiply _ _ bounds.mminus.2 bounds.mplus.2, mminus, mplus]
  have m2 : (decode n.m2 : F) = f.m2 := by
    change decode (P256RawAddition.addValue n.m0 n.m0) = f.m0 + f.m0
    rw [decode_double _ safe.m2, m0]
  have m : (decode n.m : F) = f.m := by
    change decode (P256RawAddition.addValue n.m0 n.m2) = f.m0 + f.m2
    rw [decode_add _ _ safe.m, m0, m2]
  have y2 : (decode n.y2 : F) = f.y2 := decode_double input.y safe.y2
  have s0 : (decode n.s0 : F) = f.s0 := by
    change decode (multiply n.y2 n.y2) = f.y2 ^ 2
    rw [decode_square _ bounds.y2.2, y2]
  have yfour : (decode n.yfour : F) = f.yfour := by
    change decode (multiply n.s0 n.s0) = f.s0 ^ 2
    rw [decode_square _ bounds.s0.2, s0]
  have yhalf : (decode n.yhalf : F) = f.yhalf := by
    change decode (P256HalfWords.halfValue n.yfour) = f.yfour / 2
    rw [decode_half, yfour]
  have s : (decode n.s : F) = f.s := by
    change decode (multiply input.x n.s0) = decode input.x * f.s0
    rw [decode_multiply _ _ within.1 bounds.s0.2, s0]
  have s2 : (decode n.s2 : F) = f.s2 := by
    change decode (P256RawAddition.addValue n.s n.s) = f.s + f.s
    rw [decode_double _ safe.s2, s]
  have msq : (decode n.msq : F) = f.msq := by
    change decode (multiply n.m n.m) = f.m ^ 2
    rw [decode_square _ bounds.m.2, m]
  have xout : (decode n.xout : F) = f.xout := by
    change decode (P256RawSubtraction.rawValue n.msq n.s2) = f.msq - f.s2
    rw [decode_subtract _ _ safe.xout, msq, s2]
  have delta : (decode n.delta : F) = f.delta := by
    change decode (P256RawSubtraction.rawValue n.s n.xout) = f.s - f.xout
    rw [decode_subtract _ _ safe.delta, s, xout]
  have ytmp : (decode n.ytmp : F) = f.ytmp := by
    change decode (multiply n.delta n.m) = f.delta * f.m
    rw [decode_multiply _ _ bounds.delta.2 bounds.m.2, delta, m]
  have yout : (decode n.yout : F) = f.yout := by
    change decode (P256RawSubtraction.rawValue n.ytmp n.yhalf) = f.ytmp - f.yhalf
    rw [decode_subtract _ _ safe.yout, ytmp, yhalf]
  exact ⟨z2, mplus, zy, zout, mminus, m0, m2, m, y2, s0, yfour, yhalf, s, s2, msq, xout, delta, ytmp, yout⟩

theorem complete_field_output (input : Point Nat)
    (within : input.x < limbModulus ∧ input.y < limbModulus ∧ input.z < limbModulus) (safe : Safe input) :
    PointRel (fun value coordinate => (decode value : F) = coordinate)
      (result (calculate integers input)) (result (calculate field (decoded input))) :=
  result_related _ _ _ (complete_field_trace input within safe)

end Cryptopals.P256DoubleField
