import SEAModularRootPowerWork
import SEATonelliHalvingWork

set_option autoImplicit false

/-! The literal repeated-squaring search. Every reached row, including the
terminal comparison, is paid. In particular this does not price a search
as repeated calls to exponentiation. -/
namespace Cryptopals.SEATonelliSearchWork

open SchoofCrtStepWork SEAModularRootPowerWork

structure Report where
  value : Option Nat
  work : Nat
  squarings : Nat

def guardCost (p : Nat) [Fact (Nat.Prime p)] (limit index : Nat) (square : ZMod p) : Nat :=
  charge index limit + charge (square.val : Int) 1 + 3

def guardBudget (p : Nat) : Nat := 2*controlUnit p+3
def rowBudget (p : Nat) : Nat := guardBudget p+SEAFieldPowerWork.unitBudget p+controlUnit p+2

def search (p : Nat) [Fact (Nat.Prime p)] (limit : Nat) : Nat → ZMod p → Nat → Report
  | 0, square, index => ⟨none,guardCost p limit index square,0⟩
  | remaining+1, square, index =>
      if square=1 then ⟨some index,guardCost p limit index square,0⟩
      else
        let later := search p limit remaining (square*square) (index+1)
        ⟨later.value,guardCost p limit index square+
          (SEAFieldPowerWork.multiply p square.val square.val ()).cost+
          charge index 1+2+later.work,later.squarings+1⟩

theorem search_erasure (p : Nat) [Fact (Nat.Prime p)] (limit remaining index : Nat) (square : ZMod p) :
    (search p limit remaining square index).value=SEATonelliLoop59.squareSearch remaining square index := by
  induction remaining generalizing square index with
  | zero => rfl
  | succ remaining ih =>
    rw [search,SEATonelliLoop59.squareSearch]
    split
    · rfl
    · exact ih (index+1) (square*square)

theorem squarings_bounded (p : Nat) [Fact (Nat.Prime p)] (limit remaining index : Nat) (square : ZMod p) :
    (search p limit remaining square index).squarings ≤ remaining := by
  induction remaining generalizing square index with
  | zero => exact Nat.zero_le _
  | succ remaining ih =>
    rw [search]
    split
    · exact Nat.zero_le _
    · dsimp only
      have later := ih (index+1) (square*square)
      omega

theorem guard_cost (p : Nat) [Fact (Nat.Prime p)] (limit index : Nat) (square : ZMod p)
    (limitBound : limit ≤ p.size) (indexBound : index ≤ limit) :
    guardCost p limit index square ≤ guardBudget p := by
  have hl := (SEATonelliHalvingWork.size_le_value limit).trans limitBound
  have hi := (SEATonelliHalvingWork.size_le_value index).trans (indexBound.trans limitBound)
  have hs := field_bits p square
  have h1 : (1 : Int).natAbs.size ≤ p.size := by
    change 1 ≤ p.size; have := modulus_bits p; omega
  have a := charge_bound index limit p.size (by simpa only [Int.natAbs_natCast] using hi)
    (by simpa only [Int.natAbs_natCast] using hl)
  have b := charge_bound (square.val : Int) 1 p.size
    (by simpa only [Int.natAbs_natCast] using hs) h1
  unfold guardCost guardBudget controlUnit
  omega

theorem increment_cost (p index : Nat) [Fact (Nat.Prime p)] (bounded : index ≤ p.size) :
    charge index 1 ≤ controlUnit p := by
  apply charge_bound index 1 p.size
  · simpa only [Int.natAbs_natCast] using (SEATonelliHalvingWork.size_le_value index).trans bounded
  · change 1 ≤ p.size; have := modulus_bits p; omega

theorem complete_cost (p : Nat) [Fact (Nat.Prime p)] (limit remaining index : Nat) (square : ZMod p)
    (limitBound : limit ≤ p.size) (fits : index+remaining ≤ limit) :
    (search p limit remaining square index).work ≤ (remaining+1)*rowBudget p := by
  induction remaining generalizing square index with
  | zero =>
    have controls := guard_cost p limit index square limitBound (by omega)
    change guardCost p limit index square ≤ (0+1)*rowBudget p
    unfold rowBudget
    omega
  | succ remaining ih =>
    have controls := guard_cost p limit index square limitBound (by omega)
    rw [search]
    split
    · change guardCost p limit index square ≤ _
      have leRow : guardBudget p ≤ rowBudget p := by unfold rowBudget; omega
      exact (controls.trans leRow).trans (Nat.le_mul_of_pos_left _ (by omega))
    · dsimp only
      have later := ih (index+1) (square*square) (by omega)
      have squareCanonical : 0 ≤ (square.val : Int) ∧ (square.val : Int) < p :=
        ⟨by omega,by exact_mod_cast ZMod.val_lt square⟩
      have arithmetic := SEAFieldPowerWork.multiply_cost p square.val square.val () squareCanonical squareCanonical
      have increment := increment_cost p index (by omega)
      simp only [Nat.add_mul,Nat.one_mul] at later ⊢
      unfold rowBudget at *
      omega

theorem search_some_bounds (p : Nat) [Fact (Nat.Prime p)] (limit remaining start index : Nat)
    (square : ZMod p) (returned : (search p limit remaining square start).value=some index) :
    start ≤ index ∧ index < start+remaining := by
  induction remaining generalizing square start with
  | zero => cases returned
  | succ remaining ih =>
    rw [search] at returned
    split at returned
    · have same := Option.some.inj returned
      subst index; omega
    · dsimp only at returned
      have later := ih (start+1) (square*square) returned
      omega

theorem initial_search_cost (p : Nat) [Fact (Nat.Prime p)] (exponent : Nat) (square : ZMod p)
    (bounded : exponent ≤ p.size) :
    (search p exponent exponent square 0).work ≤ (p.size+1)*rowBudget p := by
  exact (complete_cost p exponent exponent 0 square bounded (by omega)).trans
    (Nat.mul_le_mul_right _ (by omega))

end Cryptopals.SEATonelliSearchWork
