import SchoofKaratsubaEnvelope
import SchoofSignedArrayWork

set_option autoImplicit false

/-! Arithmetic-core charges for all seven local source loops at a node:
two padded half sums, two signed subtractions and three fixed-array writes.
The sign multiplication in writeCost conservatively overcharges native
addition and subtraction assignments. -/
namespace Cryptopals.SchoofKaratsubaNodeWork

open IntegerCoefficientMass SchoofSchoolbookWork SchoofSignedArrayWrites SchoofSignedArrayWork
open SchoofKaratsubaSource SchoofKaratsubaEnvelope SchoofKaratsubaShape SchoofKaratsuba

def unit (bits : Nat) : Nat := updateBudget bits + 1

def combineCost (width offset : Nat) (low sum high : List Int) : Nat :=
  writeCost sum low 0 (-1) + writeCost (writeRow sum low 0 (-1)) high 0 (-1) +
    writeCost (List.replicate width 0) low 0 1 +
    writeCost (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1 +
    writeCost (writeRow (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1)
      high (2 * offset) 1

theorem combine_cost_bound (width offset bits : Nat) (low sum high : List Int)
    (fits : Fits width offset low sum high) (unitBound : 1 < 2 ^ bits)
    (envelope : mass sum + 2 * mass low + 2 * mass high < 2 ^ bits) :
    combineCost width offset low sum high ≤ (2 * low.length + sum.length + 2 * high.length) * updateBudget bits + 5 := by
  obtain ⟨lowMiddle,highMiddle,lowFits,middleFits,highFits⟩ := fits
  have lowSmall : mass low < 2 ^ bits := by omega
  have highSmall : mass high < 2 ^ bits := by omega
  have first := write_cost_bound sum low 0 bits (-1) (by omega)
    (by simpa only [Int.natAbs_neg,Int.natAbs_one] using unitBound) lowSmall
    (by simp only [Int.natAbs_neg,Int.natAbs_one,Nat.one_mul]; omega)
  have firstMass := write_subtract_mass sum low 0 (by omega)
  have second := write_cost_bound (writeRow sum low 0 (-1)) high 0 bits (-1) (by rw [write_length]; omega)
    (by simpa only [Int.natAbs_neg,Int.natAbs_one] using unitBound) highSmall
    (by simp only [Int.natAbs_neg,Int.natAbs_one,Nat.one_mul]; omega)
  have midMass := middle_mass low sum high lowMiddle highMiddle
  have midSmall : mass (middle low sum high) < 2 ^ bits := by omega
  have third := write_cost_bound (List.replicate width 0) low 0 bits 1 (by simp only [List.length_replicate]; omega)
    (by simpa only [Int.natAbs_one] using unitBound) lowSmall
    (by simp only [mass_replicate_zero,Int.natAbs_one,Nat.one_mul,Nat.zero_add]; omega)
  have thirdMass := write_add_mass (List.replicate width 0) low 0 (by simp only [List.length_replicate]; omega)
  simp only [mass_replicate_zero,Nat.zero_add] at thirdMass
  have fourth := write_cost_bound (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset bits 1
    (by rw [write_length,List.length_replicate,middle_length]; exact middleFits)
    (by simpa only [Int.natAbs_one] using unitBound) midSmall
    (by simp only [Int.natAbs_one,Nat.one_mul]; omega)
  have fourthMass := write_add_mass (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset
    (by rw [write_length,List.length_replicate,middle_length]; exact middleFits)
  have fifth := write_cost_bound (writeRow (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1)
    high (2*offset) bits 1 (by rw [write_length,write_length,List.length_replicate]; exact highFits)
    (by simpa only [Int.natAbs_one] using unitBound) highSmall
    (by simp only [Int.natAbs_one,Nat.one_mul]; omega)
  rw [middle_length] at fourth
  unfold combineCost
  nlinarith

def localCost (left right low sum high : List Int) : Nat :=
  let offset := split left.length right.length
  sumCost (left.take offset) (left.drop offset) + sumCost (right.take offset) (right.drop offset) +
    combineCost (span left.length right.length) offset low sum high + 32

theorem local_cost_bound (left right low sum high : List Int) (bits : Nat)
    (balanced : Balanced left.length right.length)
    (lowLength : low.length = span (split left.length right.length) (split left.length right.length))
    (sumLength : sum.length = span (max (split left.length right.length) (left.length - split left.length right.length))
      (max (split left.length right.length) (right.length - split left.length right.length)))
    (highLength : high.length = span (left.length - split left.length right.length) (right.length - split left.length right.length))
    (fits : Fits (span left.length right.length) (split left.length right.length) low sum high)
    (leftSmall : mass left < 2 ^ bits) (rightSmall : mass right < 2 ^ bits) (unitSmall : 1 < 2 ^ bits)
    (envelope : mass sum + 2 * mass low + 2 * mass high < 2 ^ bits) :
    localCost left right low sum high ≤ (20 * max left.length right.length + 32) * unit bits := by
  have first := sum_cost_bound (left.take (split left.length right.length)) (left.drop (split left.length right.length)) bits
    ((mass_take left _).trans_lt leftSmall) ((mass_drop left _).trans_lt leftSmall)
  have second := sum_cost_bound (right.take (split left.length right.length)) (right.drop (split left.length right.length)) bits
    ((mass_take right _).trans_lt rightSmall) ((mass_drop right _).trans_lt rightSmall)
  have third := combine_cost_bound _ _ bits low sum high fits unitSmall envelope
  have iterations := node_iterations left.length right.length balanced
  have sizes := split_bounds left.length right.length balanced
  simp only [List.length_take,List.length_drop] at first second
  rw [Nat.min_eq_left sizes.2.1] at first
  rw [Nat.min_eq_left sizes.2.2.1] at second
  rw [lowLength,sumLength,highLength] at third
  have multiplied := Nat.mul_le_mul_right (updateBudget bits) iterations
  have large : 64 ≤ max left.length right.length := by unfold Balanced at balanced; omega
  unfold localCost unit
  dsimp only
  nlinarith

end Cryptopals.SchoofKaratsubaNodeWork
