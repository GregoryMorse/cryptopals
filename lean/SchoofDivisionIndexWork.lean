import SchoofRecurrenceSchedule
import SchoofSubtractionRowWork
import Mathlib.Data.Nat.Size

set_option autoImplicit false

/-! A conservative source-control envelope for each memo miss. It covers
base/parity tests, halving, repeated signed child-index expressions and
index administration. Cache hits bypass this entire miss envelope. -/
namespace Cryptopals.SchoofDivisionIndexWork

open SchoofRecurrenceSchedule SchoofSchoolbookWork

def operations (route : Route) (n : Nat) : List (Int×Int) :=
  (children route n).map (fun (child : Nat) => (((n/2:Nat):Int),(child:Int)-((n/2:Nat):Int)))

def signedChildren (route : Route) (n : Nat) : List Int :=
  if n ≤ 4 then [] else
    let m : Int := ((n/2:Nat):Int)
    if n%2=1 then [m+2,m,m-1,m+1] else
      match route with
      | .tagged => [m+2,m-1,m-1,m-2,m+1,m+1,m]
      | .divisionFree => [m-1,m-1,m+2,m-2,m+1,m+1,m]

theorem signed_children_exact (route : Route) (n : Nat) :
    (children route n).map (fun (child : Nat) => (child:Int))=signedChildren route n := by
  unfold children signedChildren
  by_cases small : n ≤ 4
  · simp only [ite_eq_left small,List.map_nil]
  · simp only [ite_eq_right small]
    by_cases odd : n%2=1
    · have lower : 1 ≤ n/2 := by omega
      simp only [ite_eq_left odd,List.map_cons,List.map_nil,Nat.cast_add,Nat.cast_ofNat,
        Nat.cast_one,Nat.cast_sub lower]
    · have one : 1 ≤ n/2 := by omega
      have two : 2 ≤ n/2 := by omega
      cases route <;> simp only [ite_eq_right odd,List.map_cons,List.map_nil,Nat.cast_add,
        Nat.cast_ofNat,Nat.cast_one,Nat.cast_sub one,Nat.cast_sub two]

theorem small_offset_bits (value : Int) (lower : -2 ≤ value) (upper : value ≤ 2) :
    value.natAbs.size ≤ 2 := by
  interval_cases value <;> decide

theorem operation_bounds (route : Route) (n bits : Nat) (bounded : n.size ≤ bits) :
    ∀ op ∈ operations route n, op.1.natAbs.size ≤ bits ∧ op.2.natAbs.size ≤ 2 := by
  have half : (n/2).size ≤ bits := (Nat.size_le_size (by omega : n/2 ≤ n)).trans bounded
  intro op member
  obtain ⟨child,inside,same⟩ := List.mem_map.mp member
  subst op
  have window := child_window route n child inside
  refine ⟨by simpa only [Int.natAbs_natCast] using half,?_⟩
  apply small_offset_bits <;> omega

theorem signed_operation_result (route : Route) (n : Nat) (op : Int×Int)
    (member : op ∈ operations route n) :
    0 < op.1+op.2 ∧ op.1+op.2 < (n:Int) := by
  obtain ⟨child,inside,same⟩ := List.mem_map.mp member
  subst op
  have positive := child_positive route n child inside
  have smaller := child_descends route n child inside
  dsimp only
  omega

def cost (route : Route) (n : Nat) : Nat :=
  7*charge (n:Int) 4+3*charge (n:Int) 2+
    ((operations route n).map (fun op => charge op.1 op.2)).sum+
    ((children route n).length+12)*(n.size+8)+64

def budget (bits : Nat) : Nat :=
  7*(bits+4)^2+10*(bits+3)^2+19*(bits+8)+64

theorem cost_bound (route : Route) (n bits : Nat) (bounded : n.size ≤ bits) :
    cost route n ≤ budget bits := by
  have number : (n:Int).natAbs.size ≤ bits := by simpa only [Int.natAbs_natCast] using bounded
  have tests := SchoofSubtractionRowWork.charge_of_sizes (n:Int) 4 bits 3 number (by decide)
  have halves := SchoofSubtractionRowWork.charge_of_sizes (n:Int) 2 bits 2 number (by decide)
  have ops := SchoofSubtractionRowWork.sum_map_bound (operations route n)
    (fun op => charge op.1 op.2) ((bits+3)^2) (by
      intro op member
      have pair := operation_bounds route n bits bounded op member
      simpa only [show bits+2+1=bits+3 by omega] using
        SchoofSubtractionRowWork.charge_of_sizes op.1 op.2 bits 2 pair.1 pair.2)
  have count := children_length_bound route n
  have length : (operations route n).length=(children route n).length := by
    simp only [operations,List.length_map]
  have opBound := Nat.mul_le_mul_right ((bits+3)^2) count
  have admin := Nat.mul_le_mul (show (children route n).length+12 ≤ 19 by omega)
    (show n.size+8 ≤ bits+8 by omega)
  have testBound := Nat.mul_le_mul_left 7 tests
  have halfBound := Nat.mul_le_mul_left 3 halves
  rw [length] at ops
  unfold cost budget
  have four : bits+3+1=bits+4 := by omega
  have three : bits+2+1=bits+3 := by omega
  rw [four] at testBound
  rw [three] at halfBound
  omega

end Cryptopals.SchoofDivisionIndexWork
