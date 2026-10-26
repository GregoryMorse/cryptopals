import SchoofKaratsubaSource

set_option autoImplicit false

/-! Signed raw mass bounds for every node and every retained write prefix.
The factor five covers both signed subtractions and all three additions. -/
namespace Cryptopals.SchoofKaratsubaEnvelope

open IntegerCoefficientMass SchoofSignedArrayWrites SchoofKaratsubaSource
open SchoofKaratsubaShape SchoofTorsionRing SchoofKaratsuba

theorem middle_mass (low sum high : List Int)
    (lowFits : low.length ≤ sum.length) (highFits : high.length ≤ sum.length) :
    mass (middle low sum high) ≤ mass sum + mass low + mass high := by
  have first := write_subtract_mass sum low 0 (by omega)
  have second := write_subtract_mass (writeRow sum low 0 (-1)) high 0 (by rw [write_length]; omega)
  dsimp only [middle]
  omega

theorem combine_prefixes (width offset : Nat) (low sum high : List Int)
    (fits : Fits width offset low sum high) (count : Nat) :
    mass (writeRow sum (low.take count) 0 (-1)) ≤ mass sum + mass low ∧
    mass (writeRow (writeRow sum low 0 (-1)) (high.take count) 0 (-1)) ≤ mass sum + mass low + mass high ∧
    mass (writeRow (List.replicate width 0) (low.take count) 0 1) ≤ mass low ∧
    mass (writeRow (writeRow (List.replicate width 0) low 0 1) ((middle low sum high).take count) offset 1) ≤
      mass sum + 2 * mass low + mass high ∧
    mass (writeRow (writeRow (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1)
      (high.take count) (2 * offset) 1) ≤ mass sum + 2 * mass low + 2 * mass high := by
  obtain ⟨lowMiddle,highMiddle,lowFits,middleFits,highFits⟩ := fits
  have subLow := write_prefix_mass sum low 0 count (-1) (by omega)
  have fullSubLow := write_subtract_mass sum low 0 (by omega)
  have subHigh := write_prefix_mass (writeRow sum low 0 (-1)) high 0 count (-1) (by rw [write_length]; omega)
  have midMass := middle_mass low sum high lowMiddle highMiddle
  have addLow := write_prefix_mass (List.replicate width 0) low 0 count 1 (by simp only [List.length_replicate]; omega)
  have fullAddLow := write_add_mass (List.replicate width 0) low 0 (by simp only [List.length_replicate]; omega)
  have addMiddle := write_prefix_mass (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset count 1
    (by rw [write_length, List.length_replicate, middle_length]; exact middleFits)
  have fullAddMiddle := write_add_mass (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset
    (by rw [write_length, List.length_replicate, middle_length]; exact middleFits)
  have addHigh := write_prefix_mass (writeRow (writeRow (List.replicate width 0) low 0 1) (middle low sum high) offset 1)
    high (2 * offset) count 1 (by rw [write_length,write_length,List.length_replicate]; exact highFits)
  simp only [Int.natAbs_neg,Int.natAbs_one,Nat.one_mul,mass_replicate_zero,Nat.zero_add] at *
  omega

theorem combine_mass (width offset : Nat) (low sum high : List Int)
    (fits : Fits width offset low sum high) :
    mass (combine width offset low sum high) ≤ mass sum + 2 * mass low + 2 * mass high := by
  have last := (combine_prefixes width offset low sum high fits high.length).2.2.2.2
  simpa only [List.take_length, combine] using last

theorem combine_uniform (width offset : Nat) (low sum high : List Int)
    (fits : Fits width offset low sum high) (bound : Nat)
    (hl : mass low ≤ bound) (hs : mass sum ≤ bound) (hh : mass high ≤ bound) :
    mass (combine width offset low sum high) ≤ 5 * bound := by
  have total := combine_mass width offset low sum high fits
  omega

theorem child_lengths (left right : List Int) (balanced : Balanced left.length right.length) :
    max (left.take (split left.length right.length)).length (right.take (split left.length right.length)).length ≤ upper left.length right.length ∧
    max (left.drop (split left.length right.length)).length (right.drop (split left.length right.length)).length ≤ upper left.length right.length ∧
    max (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length))).length
      (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length))).length ≤ upper left.length right.length := by
  have bounds := split_bounds left.length right.length balanced
  have sums := sum_lengths_bound left.length right.length balanced
  simp only [List.length_take,List.length_drop,length_addCoefficientLists]
  omega

theorem run_mass (depth : Nat) (left right : List Int) (within : max left.length right.length ≤ 2 ^ depth) :
    mass (run left right) ≤ 5 ^ depth * (mass left * mass right) := by
  induction depth generalizing left right with
  | zero =>
      rw [run]
      split_ifs with empty small
      · simp only [mass_nil, Nat.zero_le]
      · simpa only [pow_zero,Nat.one_mul] using SchoofSchoolbookBounds.convolution_mass left right
      · simp only [pow_zero] at within
        omega
  | succ depth ih =>
      rw [run]
      split_ifs with empty small
      · simp only [mass_nil,Nat.zero_le]
      · have bound := SchoofSchoolbookBounds.convolution_mass left right
        have one : 1 ≤ 5 ^ (depth+1) := Nat.one_le_pow _ _ (by decide)
        exact bound.trans (by nlinarith)
      · have sizes := child_lengths left right small
        have halves := (half_depth left.length right.length depth within).2
        have low := ih (left.take (split left.length right.length)) (right.take (split left.length right.length))
          (sizes.1.trans halves)
        have high := ih (left.drop (split left.length right.length)) (right.drop (split left.length right.length))
          (sizes.2.1.trans halves)
        have sum := ih
          (addCoefficientLists (left.take (split left.length right.length)) (left.drop (split left.length right.length)))
          (addCoefficientLists (right.take (split left.length right.length)) (right.drop (split left.length right.length)))
          (sizes.2.2.trans halves)
        have lowBound := low.trans (Nat.mul_le_mul_left (5 ^ depth)
          (Nat.mul_le_mul (mass_take left _) (mass_take right _)))
        have highBound := high.trans (Nat.mul_le_mul_left (5 ^ depth)
          (Nat.mul_le_mul (mass_drop left _) (mass_drop right _)))
        have sumBound := sum.trans (Nat.mul_le_mul_left (5 ^ depth)
          (Nat.mul_le_mul (mass_halves left _) (mass_halves right _)))
        have total := combine_uniform _ _ _ _ _ (node_fits left right small)
          (5 ^ depth * (mass left * mass right)) lowBound sumBound highBound
        dsimp only
        change mass (combine _ (split left.length right.length) _ _ _) ≤ _
        simpa only [split,pow_succ,Nat.mul_assoc,Nat.mul_left_comm,Nat.mul_comm] using total

def height (depth : Nat) (left right : List Int) : Nat :=
  5 ^ (depth + 1) * ((mass left + 1) * (mass right + 1))

theorem height_positive (depth : Nat) (left right : List Int) : 0 < height depth left right := by
  unfold height
  positivity

theorem input_height (depth : Nat) (left right : List Int) :
    mass left < height depth left right ∧ mass right < height depth left right ∧
      mass left * mass right < height depth left right := by
  have one : 1 ≤ 5 ^ (depth+1) := Nat.one_le_pow _ _ (by decide)
  have product : mass left + mass right + mass left * mass right + 1 =
      (mass left + 1) * (mass right + 1) := by ring
  have lower : mass left + mass right + mass left * mass right + 1 ≤ height depth left right := by
    rw [product]
    simpa only [Nat.one_mul, height] using
      Nat.mul_le_mul_right ((mass left + 1) * (mass right + 1)) one
  omega

theorem result_height (depth : Nat) (left right : List Int) (within : max left.length right.length ≤ 2 ^ depth) :
    mass (run left right) < height depth left right := by
  have output := run_mass depth left right within
  have inputs := input_height depth left right
  have factor : 5 ^ depth * (mass left * mass right) < height depth left right := by
    unfold height
    rw [pow_succ]
    have positive : 0 < 5 ^ depth := by positivity
    nlinarith
  exact output.trans_lt factor

theorem child_height (depth : Nat) (left right childLeft childRight : List Int)
    (hl : mass childLeft ≤ mass left) (hr : mass childRight ≤ mass right) :
    height depth childLeft childRight ≤ height (depth + 1) left right := by
  have product := Nat.mul_le_mul (Nat.add_le_add_right hl 1) (Nat.add_le_add_right hr 1)
  have power : 5 ^ (depth+1) ≤ 5 ^ (depth+1+1) := Nat.pow_le_pow_right (by decide) (by omega)
  exact Nat.mul_le_mul power product

end Cryptopals.SchoofKaratsubaEnvelope
