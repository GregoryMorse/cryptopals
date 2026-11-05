import SEAEntrySplitWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete manual witness arithmetic, with the already computed odd
part shared across witnesses. Every initial reduction, binary-power row,
short-circuit outcome and reached repeated square is paid. The meaning is
the existing strong-witness computation, not a new primality assumption. -/
namespace Cryptopals.SEAEntryWitnessWork

open SchoofCrtStepWork

structure Report where
  accepted : Bool
  squares : Nat
  work : Nat

def chainCost (n value fuel : Nat) : Nat :=
  charge value value + charge (value * value : Nat) n +
    charge (value * value % n : Nat) (n - 1 : Nat) + charge n 1 +
    charge fuel 0 + charge fuel 1 + 10

def chain (n : Nat) : Nat → Nat → Report
  | _, 0 => ⟨false, 0, 1⟩
  | value, fuel + 1 =>
      let squared := value * value % n
      let paid := chainCost n value (fuel + 1)
      if squared == n - 1 then ⟨true, 1, paid + 1⟩ else
        let later := chain n squared fuel
        ⟨later.accepted, later.squares + 1, paid + later.work + 2⟩

def chainBits (n : Nat) : Nat := n.size + 4
def chainUnit (n : Nat) : Nat := SEAFieldPowerWork.unitBudget n + 4 * (2 * chainBits n + 1)^2 + 13

def normalizationCost (n value : Nat) : Nat :=
  charge value n + charge ((value : Int).tmod n) n +
    charge ((value : Int).tmod n + n) n + charge n 0 + 10

def normalizationBudget (n : Nat) : Nat := 4 * (2 * (n.size + 1) + 1)^2 + 10

theorem csharp_normalization_value (n value : Nat) (within : value < n) :
    (((value : Int).tmod n + n).tmod n) = value := by
  have nonnegative : (0 : Int) ≤ value := by omega
  have canonical : (value : Int) % n = value := Int.emod_eq_of_lt nonnegative (by exact_mod_cast within)
  have first : (value : Int).tmod n = value := by
    rw [Int.tmod_eq_emod, ite_eq_left (Or.inl nonnegative)]
    simp only [Int.natCast_zero, sub_zero, canonical]
  rw [first, Int.tmod_eq_emod, ite_eq_left (Or.inl (by omega : (0 : Int) ≤ (value : Int) + n))]
  simp [canonical]

theorem csharp_normalization_cost (n value : Nat) (positive : 0 < n) (within : value < n) :
    normalizationCost n value ≤ normalizationBudget n := by
  have valueBits := Nat.size_le_size (Nat.le_of_lt within)
  have remainder := SEASeriesReductionWork.signed_remainder_bits value n positive
  have shifted := SEASeriesReductionWork.shifted_remainder_bits value n positive
  have first := charge_bound value n (n.size + 1)
    (by simp only [Int.natAbs_natCast]; omega) (by simp only [Int.natAbs_natCast]; omega)
  have second := charge_bound ((value : Int).tmod n) n (n.size + 1)
    (by omega) (by simp only [Int.natAbs_natCast]; omega)
  have third := charge_bound ((value : Int).tmod n + n) n (n.size + 1)
    shifted (by simp only [Int.natAbs_natCast]; omega)
  have fourth := charge_bound n 0 (n.size + 1)
    (by simp only [Int.natAbs_natCast]; omega) (by simp)
  unfold normalizationCost normalizationBudget
  omega

theorem power_reference (csharp : Bool) (n basis exponent : Nat) (positive : 0 < n) :
    (SEAFieldPowerWork.compute csharp n basis exponent).value.toNat =
      ModularArithmetic.powMod basis exponent n := by
  let _ : NeZero n := ⟨by omega⟩
  have canonical := SEAFieldPowerWork.compute_canonical csharp n positive basis exponent
  have natural : ((SEAFieldPowerWork.compute csharp n basis exponent).value.toNat : Int) =
      (SEAFieldPowerWork.compute csharp n basis exponent).value := Int.toNat_of_nonneg canonical.1
  have naturalBound : (SEAFieldPowerWork.compute csharp n basis exponent).value.toNat < n := by omega
  have field : ((SEAFieldPowerWork.compute csharp n basis exponent).value.toNat : ZMod n) =
      (basis : ZMod n)^exponent := by
    rw [← Int.cast_natCast, natural]
    simpa only [Int.cast_natCast] using SEAFieldPowerWork.compute_field csharp n positive basis exponent
  have same := congrArg ZMod.val field
  simp only [ZMod.val_natCast, Nat.mod_eq_of_lt naturalBound, ← Nat.cast_pow] at same
  exact same.trans (ModularArithmetic.powMod_eq basis exponent n).symm

theorem chain_erasure (n value fuel : Nat) :
    (chain n value fuel).accepted = Rsa39MillerRabinSource.acceptsSquareChain n value fuel := by
  induction fuel generalizing value with
  | zero => rfl
  | succ fuel ih =>
      by_cases hit : (value * value % n == n - 1) = true
      · simp only [chain, hit, ite_true, Rsa39MillerRabinSource.acceptsSquareChain, Bool.true_or]
      · simp only [chain, hit, Rsa39MillerRabinSource.acceptsSquareChain, Bool.false_or]
        exact ih _

theorem chain_squares (n value fuel : Nat) : (chain n value fuel).squares ≤ fuel := by
  induction fuel generalizing value with
  | zero => rfl
  | succ fuel ih =>
      have later := ih (value * value % n)
      rw [chain]
      split <;> dsimp only <;> omega

theorem chain_row_cost (n value fuel : Nat) (positive : 0 < n)
    (valueBound : value < n) (fuelBound : fuel ≤ n.size) :
    chainCost n value fuel + 3 ≤ chainUnit n := by
  have naturalValue : (0 : Int) ≤ value ∧ (value : Int) < n := by exact_mod_cast And.intro (Nat.zero_le value) valueBound
  have product := SEAFieldPowerWork.multiply_cost n value value () naturalValue naturalValue
  have productFee : charge value value + charge (value * value : Nat) n + 4 ≤ SEAFieldPowerWork.unitBudget n := by
    simpa only [SEAFieldPowerWork.multiply, Nat.cast_mul] using product
  have squaredBits := Nat.size_le_size (Nat.le_of_lt (Nat.mod_lt (value * value) positive))
  have minusBits := Nat.size_le_size (Nat.sub_le n 1)
  have fuelBits := (SEAEntrySplitWork.size_le_value fuel).trans fuelBound
  have compare := charge_bound (value * value % n : Nat) (n - 1 : Nat) (chainBits n)
    (by simp only [Int.natAbs_natCast]; unfold chainBits; omega)
    (by simp only [Int.natAbs_natCast]; unfold chainBits; omega)
  have subtract := charge_bound n 1 (chainBits n)
    (by simp only [Int.natAbs_natCast]; unfold chainBits; omega)
    (by change 1 ≤ chainBits n; unfold chainBits; omega)
  have test := charge_bound fuel 0 (chainBits n)
    (by simp only [Int.natAbs_natCast]; unfold chainBits; omega) (by simp)
  have decrement := charge_bound fuel 1 (chainBits n)
    (by simp only [Int.natAbs_natCast]; unfold chainBits; omega)
    (by change 1 ≤ chainBits n; unfold chainBits; omega)
  unfold chainCost chainUnit
  omega

theorem chain_complete_cost (n value fuel : Nat) (positive : 0 < n)
    (valueBound : value < n) (fuelBound : fuel ≤ n.size) :
    (chain n value fuel).work ≤ fuel * chainUnit n + 1 := by
  induction fuel generalizing value with
  | zero => simp [chain]
  | succ fuel ih =>
      have row := chain_row_cost n value (fuel + 1) positive valueBound fuelBound
      have later := ih (value * value % n) (Nat.mod_lt _ positive) (by omega)
      rw [chain]
      split <;> dsimp only <;> simp only [Nat.add_mul, Nat.one_mul] <;> omega

def baseCost (n basis : Nat) : Nat := charge basis n + charge (basis % n : Nat) 0 + charge n 1 + 6

def decisionCost (n value shifts : Nat) : Nat :=
  charge value 1 + charge value (n - 1 : Nat) + charge n 1 + charge shifts 1 + 6

def compute (csharp : Bool) (n basis odd shifts : Nat) : Report :=
  let reduced := basis % n
  let initialFee := baseCost n basis
  if reduced == 0 then ⟨true, 0, initialFee + 1⟩ else
    let powered := SEAFieldPowerWork.compute csharp n reduced odd
    let value := powered.value.toNat
    let paid := initialFee + powered.cost +
      (if csharp then normalizationCost n reduced else 0) + decisionCost n value shifts
    if value == 1 || value == n - 1 then ⟨true, 0, paid + 1⟩ else
      let later := chain n value (shifts - 1)
      ⟨later.accepted, later.squares, paid + later.work + 2⟩

def bits (n inputBits : Nat) : Nat := n.size + inputBits + 4

def budget (n inputBits : Nat) : Nat :=
  7 * (2 * bits n inputBits + 1)^2 + 16 +
    SEAFieldPowerWork.budget n n.size n.size + normalizationBudget n + n.size * chainUnit n

theorem computed_acceptance (csharp : Bool) (n basis odd shifts : Nat) (positive : 0 < n) :
    (compute csharp n basis odd shifts).accepted =
      if basis % n == 0 then true else
        let value := ModularArithmetic.powMod (basis % n) odd n
        value == 1 || value == n - 1 || Rsa39MillerRabinSource.acceptsSquareChain n value (shifts - 1) := by
  unfold compute
  dsimp only
  split
  · rfl
  · rw [power_reference csharp n (basis % n) odd positive]
    by_cases hit : (ModularArithmetic.powMod (basis % n) odd n == 1 ||
        ModularArithmetic.powMod (basis % n) odd n == n - 1) = true
    · simp only [hit, ite_true, Bool.true_or]
    · simp only [hit, Bool.false_or]
      exact chain_erasure _ _ _

theorem source_erasure (csharp : Bool) (n basis : Nat) (positive : 0 < n) :
    (compute csharp n basis (SEAEntrySplitWork.compute (n - 1)).odd
      (SEAEntrySplitWork.compute (n - 1)).shifts).accepted = Rsa39MillerRabinSource.witnessPass n basis := by
  rw [computed_acceptance csharp n basis _ _ positive]
  rw [(SEAEntrySplitWork.value_erasure (n - 1)).1, (SEAEntrySplitWork.value_erasure (n - 1)).2]
  rfl

theorem complete_cost (csharp : Bool) (n basis odd shifts inputBits : Nat) (positive : 0 < n)
    (basisBits : basis.size ≤ inputBits) (oddBound : odd ≤ n) (shiftsBound : shifts ≤ n.size) :
    (compute csharp n basis odd shifts).work ≤ budget n inputBits := by
  have reducedBound := Nat.mod_lt basis positive
  have reducedBits := Nat.size_le_size (Nat.le_of_lt reducedBound)
  have basisFee := charge_bound basis n (bits n inputBits)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
  have reducedFee := charge_bound (basis % n : Nat) 0 (bits n inputBits)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega) (by simp)
  have subtractFee := charge_bound n 1 (bits n inputBits)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by change 1 ≤ bits n inputBits; unfold bits; omega)
  have normalized := csharp_normalization_cost n (basis % n) positive reducedBound
  have normalizationFee : (if csharp then normalizationCost n (basis % n) else 0) ≤ normalizationBudget n := by
    split
    · exact normalized
    · exact Nat.zero_le _
  have powered := SEAFieldPowerWork.complete_cost csharp n n.size n.size odd positive (basis % n : Nat)
    (by simpa only [Int.natAbs_natCast] using reducedBits) (Nat.size_le_size oddBound)
  have canonical := SEAFieldPowerWork.compute_canonical csharp n positive (basis % n : Nat) odd
  have valueBound : (SEAFieldPowerWork.compute csharp n (basis % n : Nat) odd).value.toNat < n := by omega
  have valueBits := Nat.size_le_size (Nat.le_of_lt valueBound)
  have minusBits := Nat.size_le_size (Nat.sub_le n 1)
  have shiftsBits := (SEAEntrySplitWork.size_le_value shifts).trans shiftsBound
  have oneFee := charge_bound (SEAFieldPowerWork.compute csharp n (basis % n : Nat) odd).value.toNat 1 (bits n inputBits)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by change 1 ≤ bits n inputBits; unfold bits; omega)
  have minusFee := charge_bound (SEAFieldPowerWork.compute csharp n (basis % n : Nat) odd).value.toNat (n - 1 : Nat) (bits n inputBits)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
  have shiftsFee := charge_bound shifts 1 (bits n inputBits)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by change 1 ≤ bits n inputBits; unfold bits; omega)
  have later := chain_complete_cost n _ (shifts - 1) positive valueBound ((Nat.sub_le shifts 1).trans shiftsBound)
  have extended := Nat.mul_le_mul_right (chainUnit n) ((Nat.sub_le shifts 1).trans shiftsBound)
  unfold compute
  dsimp only
  split
  · dsimp only [baseCost, budget]
    omega
  · split <;> dsimp only [baseCost, decisionCost, budget] <;> omega

end Cryptopals.SEAEntryWitnessWork
