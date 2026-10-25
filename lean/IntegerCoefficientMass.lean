import SchoofKaratsuba
import Mathlib.Data.Nat.Size

set_option autoImplicit false

/-! Signed integer coefficient envelopes before modular reduction.
The l1 mass controls every individual coefficient and is submultiplicative
for the actual low-first convolution model. No field hypothesis is used. -/
namespace Cryptopals.IntegerCoefficientMass

open SchoofTorsionRing SchoofKaratsuba

def mass : List Int → Nat
  | [] => 0
  | value :: rest => value.natAbs + mass rest

theorem mass_nil : mass [] = 0 := rfl
theorem mass_cons (value : Int) (rest : List Int) : mass (value :: rest) = value.natAbs + mass rest := rfl

theorem mass_append (left right : List Int) : mass (left ++ right) = mass left + mass right := by
  induction left with
  | nil => simp only [List.nil_append, mass, Nat.zero_add]
  | cons head tail ih => simp only [List.cons_append, mass, ih, Nat.add_assoc]

theorem mass_replicate_zero (count : Nat) : mass (List.replicate count (0 : Int)) = 0 := by
  induction count with
  | zero => rfl
  | succ count ih => simp only [List.replicate_succ, mass, Int.natAbs_zero, Nat.zero_add, ih]

theorem coefficient_bound (values : List Int) (value : Int) (member : value ∈ values) :
    value.natAbs ≤ mass values := by
  induction values with
  | nil => cases member
  | cons head tail ih =>
      rcases List.mem_cons.mp member with same | later
      · subst value; exact Nat.le_add_right _ _
      · exact (ih later).trans (Nat.le_add_left _ _)

theorem get_bound (values : List Int) (index : Nat) (within : index < values.length) :
    (values[index]'within).natAbs ≤ mass values :=
  coefficient_bound values _ (List.getElem_mem within)

theorem mass_split (values : List Int) (count : Nat) :
    mass (values.take count) + mass (values.drop count) = mass values := by
  rw [← mass_append, List.take_append_drop]

theorem mass_take (values : List Int) (count : Nat) : mass (values.take count) ≤ mass values := by
  have same := mass_split values count
  omega

theorem mass_drop (values : List Int) (count : Nat) : mass (values.drop count) ≤ mass values := by
  have same := mass_split values count
  omega

theorem mass_neg (values : List Int) : mass (values.map (-·)) = mass values := by
  induction values with
  | nil => rfl
  | cons head tail ih => simp only [List.map_cons, mass, Int.natAbs_neg, ih]

theorem mass_scale (values : List Int) (multiple : Int) :
    mass (values.map (multiple * ·)) = multiple.natAbs * mass values := by
  induction values with
  | nil => simp only [List.map_nil, mass, Nat.mul_zero]
  | cons head tail ih => simp only [List.map_cons, mass, Int.natAbs_mul, ih, Nat.mul_add]

theorem mass_add (left right : List Int) :
    mass (addCoefficientLists left right) ≤ mass left + mass right := by
  induction left generalizing right with
  | nil => simp only [addCoefficientLists, mass, Nat.zero_add, le_refl]
  | cons head tail ih =>
      cases right with
      | nil => simp only [addCoefficientLists, mass, Nat.add_zero, le_refl]
      | cons first rest =>
          simp only [addCoefficientLists, mass]
          have triangle := Int.natAbs_add_le head first
          have later := ih rest
          omega

theorem mass_subtract (left right : List Int) :
    mass (subtractCoefficients left right) ≤ mass left + mass right := by
  simpa only [subtractCoefficients, mass_neg] using mass_add left (right.map (-·))

theorem mass_halves (values : List Int) (split : Nat) :
    mass (addCoefficientLists (values.take split) (values.drop split)) ≤ mass values := by
  exact (mass_add _ _).trans (le_of_eq (mass_split values split))

theorem mass_shift (count : Nat) (values : List Int) :
    mass (List.replicate count 0 ++ values) = mass values := by
  rw [mass_append, mass_replicate_zero, Nat.zero_add]

theorem mass_product (left right : List Int) :
    mass (multiplyCoefficientLists left right) ≤ mass left * mass right := by
  induction left with
  | nil => simp only [multiplyCoefficientLists, mass, Nat.zero_mul, le_refl]
  | cons head tail ih =>
      simp only [multiplyCoefficientLists]
      have added := mass_add (right.map (head * ·)) (0 :: multiplyCoefficientLists tail right)
      simp only [mass_scale, mass, Int.natAbs_zero, Nat.zero_add] at added
      simp only [mass, Nat.add_mul]
      simpa only [Int.mul_comm] using
        added.trans (Nat.add_le_add_left ih (head.natAbs * mass right))

theorem mass_of_uniform_bound (values : List Int) (height : Nat)
    (bounded : ∀ value ∈ values, value.natAbs ≤ height) : mass values ≤ values.length * height := by
  induction values with
  | nil => simp only [mass, List.length_nil, Nat.zero_mul, le_refl]
  | cons head tail ih =>
      have first := bounded head (by simp only [List.mem_cons, true_or])
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem head member))
      simp only [mass, List.length_cons, Nat.add_mul, Nat.one_mul]
      omega

theorem coefficient_binary_bound (values : List Int) (bits : Nat)
    (bounded : mass values < 2 ^ bits) (value : Int) (member : value ∈ values) :
    value.natAbs.size ≤ bits :=
  Nat.size_le.mpr ((coefficient_bound values value member).trans_lt bounded)

end Cryptopals.IntegerCoefficientMass
