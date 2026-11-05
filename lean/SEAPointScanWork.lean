import SEAPointScanProgram

set_option autoImplicit false
set_option Elab.async false

/-! Complete source point-scan cost, including every rejected coordinate,
last loop control, exhausted root call and copies of retained points. -/
namespace Cryptopals.SEAPointScanWork

open SchoofCrtStepWork SEAPointScanProgram

def guardBudget (p : Nat) : Nat := 4 * (2 * (p.size + 2) + 1)^2 + 6

def rowBudget (csharp : Bool) (p : Nat) (a b : Int) (limit : Nat) : Nat :=
  guardBudget p + SEAPointRhsWork.budget csharp p a b + limit + 8

def budget (csharp : Bool) (p : Nat) (a b : Int) (matchingBudget : Nat) : Nat :=
  headerCost p matchingBudget + (min p p.size + 1) * rowBudget csharp p a b (min p p.size) + 3

theorem guard_cost (p limit index : Nat) (within : index ≤ p) (bounded : limit ≤ p.size) :
    guardCost p limit index ≤ guardBudget p := by
  have indexBits : (index : Int).natAbs.size ≤ p.size + 2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size within).trans (by omega : p.size ≤ p.size + 2)
  have limitBits : (limit : Int).natAbs.size ≤ p.size + 2 := by
    simpa only [Int.natAbs_natCast] using
      (SEATonelliHalvingWork.size_le_value limit).trans (by omega : limit ≤ p.size + 2)
  have pBits : (p : Int).natAbs.size ≤ p.size + 2 := by simp
  have oneBits : (1 : Int).natAbs.size ≤ p.size + 2 := by change 1 ≤ p.size + 2; omega
  have first := charge_bound index limit (p.size + 2) indexBits limitBits
  have second := charge_bound index p (p.size + 2) indexBits pBits
  have third := charge_bound index 1 (p.size + 2) indexBits oneBits
  unfold guardCost guardBudget
  omega

theorem run_complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (limit remaining index : Nat) (points : List Coordinates)
    (fieldLimit : limit ≤ p) (bitLimit : limit ≤ p.size)
    (fits : index + remaining ≤ limit) (capacity : points.length + remaining ≤ limit) :
    (run csharp p a b limit remaining index points).work ≤ (remaining + 1) * rowBudget csharp p a b limit := by
  induction remaining generalizing index points with
  | zero =>
      have guard := guard_cost p limit index (by omega) bitLimit
      simp only [run, Nat.zero_add, Nat.one_mul]
      unfold rowBudget
      omega
  | succ remaining ih =>
      have guard := guard_cost p limit index (by omega) bitLimit
      have root := SEAPointRhsWork.complete_cost csharp p a b index (by omega)
      rw [run]
      dsimp only
      split
      · dsimp only
        have paid : guardCost p limit index + (SEAPointRhsWork.compute csharp p a b index).work + 2 ≤
            rowBudget csharp p a b limit := by unfold rowBudget; omega
        exact paid.trans (Nat.le_mul_of_pos_left _ (by omega))
      · have later := ih (index + 1) points (by omega) (by omega)
        dsimp only
        unfold rowBudget at *
        simp only [Nat.add_mul, Nat.one_mul] at later ⊢
        omega
      · rename_i y returned
        have later := ih (index + 1) (points ++ [(index, y)]) (by omega)
          (by simp only [List.length_append, List.length_cons, List.length_nil]; omega)
        dsimp only
        unfold rowBudget at *
        simp only [Nat.add_mul, Nat.one_mul] at later ⊢
        omega

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (matchingBudget : Nat) (verified : Bool) :
    (compute csharp p a b matchingBudget verified).work ≤ budget csharp p a b matchingBudget := by
  have scanned := run_complete_cost csharp p a b (min p p.size) (min p p.size) 0 []
    (Nat.min_le_left _ _) (Nat.min_le_right _ _) (by omega) (by simp)
  unfold compute
  dsimp only
  split <;> dsimp only [budget] <;> omega

theorem compute_counts (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (matchingBudget : Nat) (verified : Bool) :
    (compute csharp p a b matchingBudget verified).points.length ≤ (compute csharp p a b matchingBudget verified).attempts ∧
      (compute csharp p a b matchingBudget verified).attempts ≤ min p p.size := by
  have attempts := attempts_bounded csharp p a b (min p p.size) (min p p.size) 0 []
  have points := points_bounded csharp p a b (min p p.size) (min p p.size) 0 []
  unfold compute
  dsimp only
  split
  · exact ⟨by simp, Nat.zero_le _⟩
  · exact ⟨by simpa only [List.length_nil, Nat.zero_add] using points, attempts⟩

end Cryptopals.SEAPointScanWork
