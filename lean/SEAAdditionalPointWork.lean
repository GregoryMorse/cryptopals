import SEAMatchCandidateValidity

set_option autoImplicit false
set_option Elab.async false

/-! One actual additional-point candidate test. Raw p+1-trace arithmetic
precedes the paid signed group call; no reduced-scalar or cheap-callback
premise replaces the actual input to that call. -/
namespace Cryptopals.SEAAdditionalPointWork

open AffinePointArithmetic SEAGroupArithmeticWork SchoofCrtStepWork

def scalar (p : Nat) (candidate : Int) : Int := (p : Int)+1-candidate

def scalarBits (p candidateBits : Nat) : Nat := p.size+candidateBits+3

theorem scalar_width (p : Nat) (candidate : Int) (bits : Nat) (width : candidate.natAbs.size ≤ bits) :
    (scalar p candidate).natAbs.size ≤ scalarBits p bits := by
  let first := p.size+bits+1
  have fieldBits : (p : Int).natAbs.size ≤ first := by simp only [Int.natAbs_natCast]; dsimp only [first]; omega
  have oneBits : (1 : Int).natAbs.size ≤ first := by change 1 ≤ first; dsimp only [first]; omega
  have negativeBits : (-candidate).natAbs.size ≤ first+1 := by simp only [Int.natAbs_neg]; dsimp only [first]; omega
  have added := SEAFieldScalarWork.sum_bits (p : Int) 1 first fieldBits oneBits
  have total := SEAFieldScalarWork.sum_bits ((p : Int)+1) (-candidate) (first+1) added negativeBits
  simpa only [scalar, scalarBits, first, sub_eq_add_neg, Nat.add_assoc] using total

def arithmeticCost (p : Nat) (candidate : Int) : Nat := charge p 1+charge ((p : Int)+1) candidate+3

theorem arithmetic_complete_cost (p : Nat) (candidate : Int) (bits : Nat) (width : candidate.natAbs.size ≤ bits) :
    arithmeticCost p candidate ≤ 2*(2*scalarBits p bits+1)^2+3 := by
  have fieldBits : (p : Int).natAbs.size ≤ scalarBits p bits := by simp only [Int.natAbs_natCast]; unfold scalarBits; omega
  have oneBits : (1 : Int).natAbs.size ≤ scalarBits p bits := by change 1 ≤ scalarBits p bits; unfold scalarBits; omega
  have plusBits := SEAFieldScalarWork.sum_bits (p : Int) 1 (p.size+1)
    (by simp only [Int.natAbs_natCast]; omega) (by change 1 ≤ p.size+1; omega)
  have first := charge_bound (p : Int) 1 (scalarBits p bits) fieldBits oneBits
  have second := charge_bound ((p : Int)+1) candidate (scalarBits p bits)
    (by unfold scalarBits; omega) (by unfold scalarBits; omega)
  unfold arithmeticCost
  omega

def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (candidate : Int) : Report Bool :=
  let tested := SEAGroupArithmeticWork.scale csharp p a b point (scalar p candidate)
  ⟨decide (tested.value=0), arithmeticCost p candidate+tested.work+4⟩

def budget (p bits : Nat) : Nat :=
  2*(2*scalarBits p bits+1)^2+SEAGroupArithmeticWork.scaleBudget p (scalarBits p bits)+7

theorem computed_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (candidate : Int) :
    (compute csharp p a b point candidate).value = decide (((p : Int)+1-candidate) • point=0) := rfl

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (candidate : Int) (bits : Nat)
    (width : candidate.natAbs.size ≤ bits) : (compute csharp p a b point candidate).work ≤ budget p bits := by
  have raw := arithmetic_complete_cost p candidate bits width
  have scalarWidth := scalar_width p candidate bits width
  have scaled := (SEAGroupArithmeticWork.scale_complete_cost csharp p a b aCanonical bCanonical point (scalar p candidate)).trans
    (SEAMatchingTableWork.scale_budget_mono p _ _ scalarWidth)
  dsimp only [compute, budget]
  omega

theorem retains_actual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (actual : Int)
    (order : ((p : Int)+1-actual) • point=0) : (compute csharp p a b point actual).value=true := by
  rw [computed_value]
  exact decide_eq_true order

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (point : (curve (a : ZMod p) (b : ZMod p)).Point) (candidate : Int) :
    (compute false p a b point candidate).value = (compute true p a b point candidate).value := rfl

end Cryptopals.SEAAdditionalPointWork
