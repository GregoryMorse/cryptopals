import SEAFieldPowerWork
import SEATonelliParameters59

set_option autoImplicit false

/-! Manual modular powers and the full Euler/Legendre helper rows used by
the root routine. Field representatives describe the actual canonical
integer returns; the cost is supplied by the handwritten binary loop. -/
namespace Cryptopals.SEAModularRootPowerWork

open SchoofCrtStepWork SEAFieldScalarWork

theorem field_bits (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) :
    value.val.size ≤ p.size :=
  Nat.size_le_size (ZMod.val_lt value).le

theorem modulus_bits (p : Nat) [Fact (Nat.Prime p)] : 2 ≤ p.size := by
  exact (show (2 : Nat).size ≤ p.size from Nat.size_le_size (Fact.out : Nat.Prime p).two_le)

def power (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (base : ZMod p) (exponent : Nat) :=
  SEAFieldPowerWork.compute csharp p base.val exponent

theorem power_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (base : ZMod p) (exponent : Nat) :
    (power csharp p base exponent).value=((base^exponent).val : Int) := by
  have canonical := SEAFieldPowerWork.compute_canonical csharp p
    (Fact.out : Nat.Prime p).pos base.val exponent
  change 0 ≤ (power csharp p base exponent).value ∧
    (power csharp p base exponent).value < (p : Int) at canonical
  have interpreted : ((power csharp p base exponent).value : ZMod p)=base^exponent := by
    simpa only [power,Int.cast_natCast,ZMod.natCast_zmod_val] using
      SEAFieldPowerWork.compute_field csharp p (Fact.out : Nat.Prime p).pos base.val exponent
  have representatives := congrArg (fun value : ZMod p => (value.val : Int)) interpreted
  rw [ZMod.val_intCast,Int.emod_eq_of_lt canonical.1 canonical.2] at representatives
  exact representatives

def powerBudget (p : Nat) : Nat := SEAFieldPowerWork.budget p p.size p.size

theorem power_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (base : ZMod p) (exponent : Nat) (bounded : exponent.size ≤ p.size) :
    (power csharp p base exponent).cost ≤ powerBudget p :=
  SEAFieldPowerWork.complete_cost csharp p p.size p.size exponent
    (Fact.out : Nat.Prime p).pos (base.val : Int)
    (by simpa only [Int.natAbs_natCast] using field_bits p base) bounded

def eulerExponent (p : Nat) : Nat := (p-1)/2

theorem euler_exponent_bits (p : Nat) : (eulerExponent p).size ≤ p.size :=
  Nat.size_le_size (by unfold eulerExponent; omega)

/-- All guard, exponent-construction and returned-symbol comparisons in
LegendreManual; untaken short-circuit comparisons are conservatively paid. -/
def legendreControls (p symbol : Nat) : Nat :=
  charge p 3 + charge p 2 + charge (p%2 : Nat) 0 + charge p 1 +
    charge (p-1 : Nat) 2 + charge symbol (p-1 : Nat) +
    charge symbol 0 + charge symbol 1 + 12

def controlUnit (p : Nat) : Nat := (2*p.size+1)^2
def legendreControlBudget (p : Nat) : Nat := 8*controlUnit p+12

theorem legendre_controls_cost (p : Nat) [Fact (Nat.Prime p)]
    (symbol : Nat) (bounded : symbol < p) :
    legendreControls p symbol ≤ legendreControlBudget p := by
  have large := modulus_bits p
  have hp : (p : Int).natAbs.size ≤ p.size := by simp
  have hm : ((p-1 : Nat) : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size (Nat.sub_le p 1)
  have hs : (symbol : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size bounded.le
  have h0 : (0 : Int).natAbs.size ≤ p.size := by simp
  have h1 : (1 : Int).natAbs.size ≤ p.size := by change 1 ≤ p.size; omega
  have h2 : (2 : Int).natAbs.size ≤ p.size := by change 2 ≤ p.size; omega
  have h3 : (3 : Int).natAbs.size ≤ p.size := by change 2 ≤ p.size; omega
  have hr : ((p%2 : Nat) : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using
      (Nat.size_le_size (by omega : p%2 ≤ 1)).trans (by change 1 ≤ p.size; omega)
  have a := charge_bound p 3 p.size hp h3
  have b := charge_bound p 2 p.size hp h2
  have c := charge_bound (p%2 : Nat) 0 p.size hr h0
  have d := charge_bound p 1 p.size hp h1
  have e := charge_bound (p-1 : Nat) 2 p.size hm h2
  have f := charge_bound symbol (p-1 : Nat) p.size hs hm
  have g := charge_bound symbol 0 p.size hs h0
  have h := charge_bound symbol 1 p.size hs h1
  unfold legendreControls legendreControlBudget controlUnit
  omega

def legendreCost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) : Nat :=
  (power csharp p value (eulerExponent p)).cost +
    legendreControls p (value^(eulerExponent p)).val

def legendreBudget (p : Nat) : Nat := powerBudget p+legendreControlBudget p

theorem legendre_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (value : ZMod p) :
    legendreCost csharp p value ≤ legendreBudget p := by
  have arithmetic := power_cost csharp p value (eulerExponent p) (euler_exponent_bits p)
  have controls := legendre_controls_cost p (value^(eulerExponent p)).val
    (ZMod.val_lt (value^(eulerExponent p)))
  unfold legendreCost legendreBudget
  omega

end Cryptopals.SEAModularRootPowerWork
