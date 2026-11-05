import SEAMatchingTableWork

set_option autoImplicit false
set_option Elab.async false

/-! The three actual scalar calls before table insertion: q, g1 and g2.
All raw scalar construction and signed widths follow from original
field/trace/product parameters, not a successful group-operation log. -/
namespace Cryptopals.SEAMatchingSetupWork

open AffinePointArithmetic SEAGroupArithmeticWork SchoofCrtStepWork

structure Context (G : Type*) where
  q : G
  g1 : G
  g2 : G

def qScalar (p : Nat) (trace : Int) : Int := (p : Int) + 1 - trace
def groupScalar (base other : Nat) : Int := ((base * other : Nat) : Int)

def operandBits (p : Nat) (trace : Int) (base leftMod rightMod : Nat) : Nat :=
  p.size + trace.natAbs.size + base.size + leftMod.size + rightMod.size + 2

def bits (p : Nat) (trace : Int) (base leftMod rightMod : Nat) : Nat := 2 * operandBits p trace base leftMod rightMod + 4

theorem scalar_widths (p : Nat) (trace : Int) (base leftMod rightMod : Nat) :
    (qScalar p trace).natAbs.size ≤ bits p trace base leftMod rightMod ∧
      (groupScalar base rightMod).natAbs.size ≤ bits p trace base leftMod rightMod ∧
      (groupScalar base leftMod).natAbs.size ≤ bits p trace base leftMod rightMod ∧
      ((p : Int) + 1).natAbs.size ≤ bits p trace base leftMod rightMod := by
  let width := operandBits p trace base leftMod rightMod
  have pBits : (p : Int).natAbs.size ≤ width := by simp only [Int.natAbs_natCast]; dsimp only [width, operandBits]; omega
  have one : (1 : Int).natAbs.size ≤ width := by change 1 ≤ width; dsimp only [width, operandBits]; omega
  have traceBits : (-trace).natAbs.size ≤ width := by simp only [Int.natAbs_neg]; dsimp only [width, operandBits]; omega
  have plus := SEAFieldScalarWork.sum_bits (p : Int) 1 width pBits one
  have signed := SEAFieldScalarWork.sum_bits ((p : Int) + 1) (-trace) (width + 1) plus (by omega)
  have right := product_bits base rightMod base.size rightMod.size (Nat.le_refl _) (Nat.le_refl _)
  have left := product_bits base leftMod base.size leftMod.size (Nat.le_refl _) (Nat.le_refl _)
  simp only [groupScalar, Int.natAbs_natCast]
  dsimp only [qScalar, bits, width, operandBits] at signed plus ⊢
  simp only [sub_eq_add_neg]
  exact ⟨by omega, by omega, by omega, by omega⟩

def arithmeticCost (p : Nat) (trace : Int) (base leftMod rightMod : Nat) : Nat :=
  charge p 1 + charge ((p : Int) + 1) trace + charge base rightMod + charge base leftMod

theorem arithmetic_cost (p : Nat) (trace : Int) (base leftMod rightMod : Nat) :
    arithmeticCost p trace base leftMod rightMod ≤ 4 * (2 * bits p trace base leftMod rightMod + 1)^2 := by
  have width := scalar_widths p trace base leftMod rightMod
  have pBits : (p : Int).natAbs.size ≤ bits p trace base leftMod rightMod := by simp only [Int.natAbs_natCast]; unfold bits operandBits; omega
  have one : (1 : Int).natAbs.size ≤ bits p trace base leftMod rightMod := by change 1 ≤ _; unfold bits operandBits; omega
  have traceBits : trace.natAbs.size ≤ bits p trace base leftMod rightMod := by unfold bits operandBits; omega
  have baseBits : (base : Int).natAbs.size ≤ bits p trace base leftMod rightMod := by simp only [Int.natAbs_natCast]; unfold bits operandBits; omega
  have rightBits : (rightMod : Int).natAbs.size ≤ bits p trace base leftMod rightMod := by simp only [Int.natAbs_natCast]; unfold bits operandBits; omega
  have leftBits : (leftMod : Int).natAbs.size ≤ bits p trace base leftMod rightMod := by simp only [Int.natAbs_natCast]; unfold bits operandBits; omega
  have first := charge_bound p 1 _ pBits one
  have second := charge_bound ((p : Int) + 1) trace _ width.2.2.2 traceBits
  have third := charge_bound base rightMod _ baseBits rightBits
  have fourth := charge_bound base leftMod _ baseBits leftBits
  unfold arithmeticCost
  omega

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base leftMod rightMod : Nat) :
    Report (Context (curve (a : ZMod p) (b : ZMod p)).Point) :=
  let q := SEAGroupArithmeticWork.scale csharp p a b point (qScalar p trace)
  let g1 := SEAGroupArithmeticWork.scale csharp p a b point (groupScalar base rightMod)
  let g2 := SEAGroupArithmeticWork.scale csharp p a b point (groupScalar base leftMod)
  ⟨⟨q.value, g1.value, g2.value⟩, arithmeticCost p trace base leftMod rightMod + q.work + g1.work + g2.work + 6⟩

def budget (p : Nat) (trace : Int) (base leftMod rightMod : Nat) : Nat :=
  4 * (2 * bits p trace base leftMod rightMod + 1)^2 + 3 * SEAGroupArithmeticWork.scaleBudget p (bits p trace base leftMod rightMod) + 6

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base leftMod rightMod : Nat) :
    (compute csharp p a b point trace base leftMod rightMod).work ≤ budget p trace base leftMod rightMod := by
  have width := scalar_widths p trace base leftMod rightMod
  have arithmetic := arithmetic_cost p trace base leftMod rightMod
  have q := (SEAGroupArithmeticWork.scale_complete_cost csharp p a b aCanonical bCanonical point (qScalar p trace)).trans
    (SEAMatchingTableWork.scale_budget_mono p _ _ width.1)
  have g1 := (SEAGroupArithmeticWork.scale_complete_cost csharp p a b aCanonical bCanonical point (groupScalar base rightMod)).trans
    (SEAMatchingTableWork.scale_budget_mono p _ _ width.2.1)
  have g2 := (SEAGroupArithmeticWork.scale_complete_cost csharp p a b aCanonical bCanonical point (groupScalar base leftMod)).trans
    (SEAMatchingTableWork.scale_budget_mono p _ _ width.2.2.1)
  dsimp only [compute, budget]
  omega

theorem source_values (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (trace : Int) (base leftMod rightMod : Nat) :
    (compute csharp p a b point trace base leftMod rightMod).value.q = qScalar p trace • point ∧
      (compute csharp p a b point trace base leftMod rightMod).value.g1 = groupScalar base rightMod • point ∧
      (compute csharp p a b point trace base leftMod rightMod).value.g2 = groupScalar base leftMod • point := ⟨rfl, rfl, rfl⟩

end Cryptopals.SEAMatchingSetupWork
