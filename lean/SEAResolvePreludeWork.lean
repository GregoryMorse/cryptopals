import SEAResolveCrtDomain
import SEAResolvedMatchingWork

set_option autoImplicit false
set_option Elab.async false

/-! Source resolve width guards and singleton centering. Costs use raw
integer operands; correctness reuses the closed CRT/Hasse theorem. -/
namespace Cryptopals.SEAResolvePreludeWork

open SEAGroupArithmeticWork SchoofCrtStepWork SEAControllerFallback SEAControllerExactCompletion

def centerValue (trace : Int) (modulus bound : Nat) : Int := if trace ≤ bound then trace else trace-modulus

def center (trace : Int) (modulus bound : Nat) : Report Int :=
  let guard := charge trace bound+3
  if trace ≤ bound then ⟨trace, guard+trace.natAbs.size+2⟩ else
    let result := trace-modulus
    ⟨result, guard+charge trace modulus+result.natAbs.size+3⟩

def centerBits (trace : Int) (modulus bound : Nat) : Nat := trace.natAbs.size+modulus.size+bound.size+3

def centerBudget (trace : Int) (modulus bound : Nat) : Nat :=
  2*(2*centerBits trace modulus bound+1)^2+centerBits trace modulus bound+6

theorem center_value (trace : Int) (modulus bound : Nat) : (center trace modulus bound).value=centerValue trace modulus bound := by
  unfold center centerValue
  split <;> rfl

theorem center_complete_cost (trace : Int) (modulus bound : Nat) : (center trace modulus bound).work ≤ centerBudget trace modulus bound := by
  let bits := centerBits trace modulus bound
  have traceBits : trace.natAbs.size ≤ bits := by dsimp only [bits, centerBits]; omega
  have modulusBits : (modulus : Int).natAbs.size ≤ bits := by simp only [Int.natAbs_natCast]; dsimp only [bits, centerBits]; omega
  have boundBits : (bound : Int).natAbs.size ≤ bits := by simp only [Int.natAbs_natCast]; dsimp only [bits, centerBits]; omega
  have raw := SEAFieldScalarWork.sum_bits trace (-(modulus : Int)) (trace.natAbs.size+modulus.size)
    (by omega) (by simp only [Int.natAbs_neg, Int.natAbs_natCast]; omega)
  have resultBits : (trace-(modulus : Int)).natAbs.size ≤ bits := by
    simp only [sub_eq_add_neg]
    dsimp only [bits, centerBits]
    omega
  have guarded := charge_bound trace (bound : Int) bits traceBits boundBits
  have subtracted := charge_bound trace (modulus : Int) bits traceBits modulusBits
  unfold center
  dsimp only
  split <;> dsimp only [centerBudget] <;> dsimp only [bits] at traceBits resultBits guarded subtracted <;> omega

theorem center_refines (trace : Int) (modulus bound : Nat) (nonnegative : 0 ≤ trace) :
    centerValue trace modulus bound=SchoofTraceCRT.centeredTrace trace.toNat modulus bound := by
  lift trace to Nat using nonnegative
  simp [centerValue, SchoofTraceCRT.centeredTrace]
  split_ifs <;> omega

theorem center_actual (csharp : Bool) (actual : Int) (observations : List Observation) (bound : Nat)
    (ready : PrimeReady observations 1) (retained : ∀ item ∈ observations, Retains actual item)
    (wide : 2*bound < (SEAControllerSingletonState59.singleState observations).2)
    (lower : -(bound : Int) ≤ actual) (upper : actual ≤ bound) :
    (center (SEAControllerSingletonState59.singleState observations).1 (SEAControllerSingletonState59.singleState observations).2 bound).value=actual := by
  rw [center_value, center_refines _ _ _ (SEAResolveCrtDomain.single_canonical csharp observations ready).1]
  exact SEAControllerResolve59.single_state_centered actual observations bound ready retained wide lower upper

def guardsCost (modulus full bound pointCount : Nat) : Nat :=
  2*charge 2 bound+charge modulus (2*bound)+charge full (2*bound)+charge pointCount 0+11

end Cryptopals.SEAResolvePreludeWork
