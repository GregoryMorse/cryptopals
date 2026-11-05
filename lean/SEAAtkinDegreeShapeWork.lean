import SEAAtkinDegreePrices

set_option autoImplicit false
set_option Elab.async false

/-! Literal public shape-guard cost, including short circuiting before
the leading-cell read. Invalid canonical arrays are covered, not silently
replaced by a supplied monic certificate. -/
namespace Cryptopals.SEAAtkinDegreeShapeWork

open SchoofIntBridge SchoofCanonicalCoefficients SEAAtkinDegreeInput SEAAtkinDegreePrices

instance (p ell : Nat) (input : Input p) : Decidable (Shape p ell input) := by
  unfold Shape
  infer_instance

def cost (ell : Nat) (cells : List Int) : Nat :=
  SchoofSchoolbookWork.charge (cells.length : Int) ((ell+2 : Nat) : Int)+5+
    (if cells.length=ell+2 then SchoofSchoolbookWork.charge cells.getLast! 1+5 else 0)

def budget (p ell count : Nat) : Nat := natUnit (count+ell+2)+(2*p.size+1)^2+10

theorem complete_cost (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) :
    cost ell input.cells≤budget p ell input.cells.length := by
  have lengthTest : SchoofSchoolbookWork.charge (input.cells.length : Int) ((ell+2 : Nat) : Int)≤
      natUnit (input.cells.length+ell+2) := nat_charge _ input.cells.length (ell+2) (by omega) (by omega)
  unfold cost budget
  by_cases length : input.cells.length=ell+2
  · rw [ite_eq_left length]
    have nonempty : input.cells≠[] := by intro empty; simp only [empty,List.length_nil] at length; omega
    have good := input.canonical _ (List.getLast_mem nonempty)
    have bits : input.cells.getLast!.natAbs.size≤p.size := by
      simpa only [List.getLast!_eq_getLast?_getD,List.getLast?_eq_some_getLast nonempty,Option.getD_some] using
        SchoofCrtStepWork.canonical_bits _ p p.size good (Nat.le_refl _)
    have one : (1 : Int).natAbs.size≤p.size := by
      have positive := Nat.size_pos.mpr (Fact.out : Nat.Prime p).pos
      change 1≤p.size
      omega
    have lead : SchoofSchoolbookWork.charge input.cells.getLast! (1 : Int)≤(2*p.size+1)^2 :=
      SchoofCrtStepWork.charge_bound input.cells.getLast! 1 p.size bits one
    omega
  · rw [ite_eq_right length]
    omega

theorem rejected_shape (p ell : Nat) (input : Input p) : ¬Shape p ell input ↔
    input.cells.length≠ell+2 ∨ input.cells.getLast?≠some 1 := by
  unfold Shape
  tauto

end Cryptopals.SEAAtkinDegreeShapeWork
