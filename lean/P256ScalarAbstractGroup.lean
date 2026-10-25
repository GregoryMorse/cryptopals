import P256ScalarCoefficientLoop

set_option autoImplicit false

/-! The exact copy-shaped source evaluated in any additive group. The
integer coefficient proof discharges the entire signed-window identity. -/
namespace Cryptopals.P256ScalarAbstractGroup

open P256ScalarAlgebra P256CarryLimb

def ops {G : Type*} [AddGroup G] (P : G) : Ops G :=
  ⟨fun Q => Q + Q, (· + ·), fun n => (n : Int) • P,
    fun Q sign => if sign % radix = 0 then Q else -Q,
    fun left right condition => if condition % P256SimdLane.laneRadix = 0 then right else left⟩

theorem operations_related {G : Type*} [AddGroup G] (P : G) :
    OpRel (fun coefficient point => point = coefficient • P) P256ScalarCoefficientStep.ops (ops P) := by
  constructor
  · intro a b represented
    change b + b = (a + a) • P
    rw [add_zsmul, represented]
  · intro a b c d left right
    change c + d = (a + b) • P
    rw [add_zsmul, left, right]
  · intro index
    rfl
  · intro a b sign represented
    change (if sign % radix = 0 then b else -b) = (if sign % radix = 0 then a else -a) • P
    split_ifs <;> simp only [represented, neg_zsmul]
  · intro a b c d condition left right
    change (if condition % P256SimdLane.laneRadix = 0 then d else c) =
      (if condition % P256SimdLane.laneRadix = 0 then b else a) • P
    split_ifs <;> assumption

theorem complete_group {G : Type*} [AddGroup G] (P : G) (scalar : Words) (within : bounded scalar) :
    (P256ScalarSource.compute (ops P) scalar).point = (pack scalar : Int) • P := by
  have related := P256ScalarSource.complete_related _ _ _ (operations_related P) scalar
  exact related.1.trans (congrArg (fun coefficient : Int => coefficient • P)
    (P256ScalarCoefficientLoop.complete_coefficient scalar within))

theorem trace_output {G : Type*} [AddGroup G] (P Q : G) (magnitude sign zeroFlag : Nat) :
    (calculate (ops P) Q magnitude sign zeroFlag).output =
      if zeroFlag % P256SimdLane.laneRadix = 0 then
        (if sign % radix = 0 then (magnitude : Int) • P else -((magnitude : Int) • P)) else
        if magnitude % P256SimdLane.laneRadix = 0 then 32 • Q else
          32 • Q + (if sign % radix = 0 then (magnitude : Int) • P else -((magnitude : Int) • P)) := by
  simp only [calculate, ops, ← two_nsmul, ← mul_nsmul, Nat.reduceMul]

end Cryptopals.P256ScalarAbstractGroup
