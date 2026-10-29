import SEATonelliSearchWork

set_option autoImplicit false

/-! The actual Tonelli update prices the shifted exponent, manual power,
two reduced products and the unreduced triple product separately. No
assumption about successful root recovery is needed for this work bound. -/
namespace Cryptopals.SEATonelliUpdateWork

open SchoofCrtStepWork SEAModularRootPowerWork SEATonelliHalvingWork

theorem shifted_exponent_bits (p exponent index : Nat)
    (within : index < exponent) (bounded : exponent ≤ p.size) :
    (2^(exponent-index-1)).size ≤ p.size := by
  rw [Nat.size_pow]
  omega

def shiftCost (exponent index : Nat) : Nat :=
  charge exponent index + charge (exponent-index : Nat) 1 +
    charge (2^(exponent-index-1) : Nat) (exponent-index-1 : Nat) + charge index 0 + 6

def shiftBudget (p : Nat) : Nat := 4*controlUnit p+6

theorem shift_cost (p : Nat) [Fact (Nat.Prime p)] (exponent index : Nat)
    (within : index < exponent) (bounded : exponent ≤ p.size) :
    shiftCost exponent index ≤ shiftBudget p := by
  have he : (exponent : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using (size_le_value exponent).trans bounded
  have hi : (index : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using (size_le_value index).trans (by omega)
  have hd : ((exponent-index : Nat) : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using (size_le_value (exponent-index)).trans (by omega)
  have hk : ((exponent-index-1 : Nat) : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using (size_le_value (exponent-index-1)).trans (by omega)
  have hs : ((2^(exponent-index-1) : Nat) : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using shifted_exponent_bits p exponent index within bounded
  have h0 : (0 : Int).natAbs.size ≤ p.size := by simp
  have h1 : (1 : Int).natAbs.size ≤ p.size := by change 1 ≤ p.size; have := modulus_bits p; omega
  have a := charge_bound exponent index p.size he hi
  have b := charge_bound (exponent-index : Nat) 1 p.size hd h1
  have c := charge_bound (2^(exponent-index-1) : Nat) (exponent-index-1 : Nat) p.size hs hk
  have d := charge_bound index 0 p.size hi h0
  unfold shiftCost shiftBudget controlUnit
  omega

def tripleCost (p : Nat) (residue adjustment : Int) : Nat :=
  charge residue adjustment + charge (residue*adjustment) adjustment +
    charge (residue*adjustment*adjustment) p + 4

def tripleBudget (p : Nat) : Nat :=
  (2*p.size+1)^2+(3*p.size+1)^2+(4*p.size+1)^2+4

theorem triple_cost (p : Nat) [Fact (Nat.Prime p)] (residue adjustment : ZMod p) :
    tripleCost p residue.val adjustment.val ≤ tripleBudget p := by
  have hr : (residue.val : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using field_bits p residue
  have ha : (adjustment.val : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast] using field_bits p adjustment
  have product := signed_product_bits (residue.val : Int) adjustment.val p.size p.size hr ha
  have triple := signed_product_bits ((residue.val : Int)*adjustment.val) adjustment.val
    (p.size+p.size) p.size product ha
  have a := charge_bound residue.val adjustment.val p.size hr ha
  have b := SchoofSubtractionRowWork.charge_of_sizes
    ((residue.val : Int)*adjustment.val) adjustment.val (2*p.size) p.size
    (by simpa only [two_mul] using product) ha
  have c := SchoofSubtractionRowWork.charge_of_sizes
    ((residue.val : Int)*adjustment.val*adjustment.val) p (3*p.size) p.size
    (by convert triple using 1; omega) (by simp)
  change charge ((residue.val : Int)*adjustment.val) adjustment.val ≤
    (2*p.size+p.size+1)^2 at b
  change charge ((residue.val : Int)*adjustment.val*adjustment.val) p ≤
    (3*p.size+p.size+1)^2 at c
  have eb : 2*p.size+p.size+1=3*p.size+1 := by omega
  have ec : 3*p.size+p.size+1=4*p.size+1 := by omega
  rw [eb] at b
  rw [ec] at c
  unfold tripleCost tripleBudget
  omega

structure Report (p : Nat) where
  value : SEATonelliStep59.State (ZMod p)
  work : Nat

def update (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (index : Nat) : Report p :=
  let adjustment := SEATonelliStep59.adjustment state index
  ⟨SEATonelliStep59.step state index,
    shiftCost state.exponent index+
    (power csharp p state.factor (2^(state.exponent-index-1))).cost+
    (SEAFieldPowerWork.multiply p state.root.val adjustment.val ()).cost+
    tripleCost p state.residue.val adjustment.val+
    (SEAFieldPowerWork.multiply p adjustment.val adjustment.val ()).cost⟩

def budget (p : Nat) : Nat :=
  shiftBudget p+powerBudget p+2*SEAFieldPowerWork.unitBudget p+tripleBudget p

theorem update_exponent (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (index : Nat) :
    (update csharp p state index).value.exponent=index := rfl

theorem update_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (index : Nat) :
    (update csharp p state index).value=SEATonelliStep59.step state index := rfl

theorem adjustment_manual_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (index : Nat) :
    (power csharp p state.factor (2^(state.exponent-index-1))).value=
      ((SEATonelliStep59.adjustment state index).val : Int) :=
  power_value csharp p state.factor _

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (state : SEATonelliStep59.State (ZMod p)) (index : Nat)
    (within : index < state.exponent) (bounded : state.exponent ≤ p.size) :
    (update csharp p state index).work ≤ budget p := by
  let adjustment := SEATonelliStep59.adjustment state index
  have controls := shift_cost p state.exponent index within bounded
  have arithmetic := power_cost csharp p state.factor _
    (shifted_exponent_bits p state.exponent index within bounded)
  have rootCanonical : 0 ≤ (state.root.val : Int) ∧ (state.root.val : Int) < p :=
    ⟨by omega,by exact_mod_cast ZMod.val_lt state.root⟩
  have adjustCanonical : 0 ≤ (adjustment.val : Int) ∧ (adjustment.val : Int) < p :=
    ⟨by omega,by exact_mod_cast ZMod.val_lt adjustment⟩
  have rootProduct := SEAFieldPowerWork.multiply_cost p state.root.val adjustment.val () rootCanonical adjustCanonical
  have residueProduct := triple_cost p state.residue adjustment
  have factorProduct := SEAFieldPowerWork.multiply_cost p adjustment.val adjustment.val () adjustCanonical adjustCanonical
  change shiftCost state.exponent index+
    (power csharp p state.factor (2^(state.exponent-index-1))).cost+
    (SEAFieldPowerWork.multiply p state.root.val adjustment.val ()).cost+
    tripleCost p state.residue.val adjustment.val+
    (SEAFieldPowerWork.multiply p adjustment.val adjustment.val ()).cost ≤ _
  unfold budget
  omega

end Cryptopals.SEATonelliUpdateWork
