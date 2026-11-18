import Mathlib.GroupTheory.OrderOfElement
import Mathlib.Data.Nat.ModEq
import Mathlib.Data.Int.ModEq

set_option autoImplicit false
set_option Elab.async false

/-! Affine scalar equations on the cyclic orbit of a supplied element.
All scalar coordinates are taken in the exact period of that element. -/
namespace Cryptopals.CyclicAffineFibers

variable {G : Type*} [AddCommGroup G] [Finite G]

theorem scaled_order (point : G) (coefficient : Nat) :
    addOrderOf (coefficient • point) =
      addOrderOf point / Nat.gcd (addOrderOf point) coefficient :=
  addOrderOf_nsmul point

theorem unit_scale_order (point : G) (coefficient : Nat)
    (unit : (addOrderOf point).Coprime coefficient) :
    addOrderOf (coefficient • point) = addOrderOf point := by
  rw [scaled_order, unit, Nat.div_one]

theorem unit_scale_nonidentity (point : G) (coefficient : Nat) (nonidentity : point ≠ 0)
    (unit : (addOrderOf point).Coprime coefficient) : coefficient • point ≠ 0 := by
  intro identity
  have order := unit_scale_order point coefficient unit
  rw [identity, addOrderOf_zero] at order
  exact nonidentity (AddMonoid.addOrderOf_eq_one_iff.mp order.symm)

omit [Finite G] in
theorem point_equation_iff (point : G) (offset coefficient coordinate target : Nat) :
    offset • point + coefficient • (coordinate • point) = target • point ↔
      offset + coefficient * coordinate ≡ target [MOD addOrderOf point] := by
  rw [← mul_nsmul, ← add_nsmul, Nat.mul_comm coordinate coefficient, nsmul_eq_nsmul_iff_modEq]

theorem point_equation_solvable_iff (point : G) (offset coefficient target : Nat) :
    (∃ coordinate : Fin (addOrderOf point),
      offset • point + coefficient • (coordinate.val • point) = target • point) ↔
        (Nat.gcd (addOrderOf point) coefficient : Int) ∣ (target : Int) - offset := by
  let order := addOrderOf point
  let divisor := Nat.gcd order coefficient
  have orderDvd : (divisor : Int) ∣ (order : Int) :=
    Int.natCast_dvd_natCast.mpr (Nat.gcd_dvd_left order coefficient)
  have coefficientDvd : (divisor : Int) ∣ (coefficient : Int) :=
    Int.natCast_dvd_natCast.mpr (Nat.gcd_dvd_right order coefficient)
  constructor
  · rintro ⟨coordinate, equal⟩
    have congruent := (point_equation_iff point offset coefficient coordinate.val target).mp equal
    have difference := orderDvd.trans (Nat.modEq_iff_dvd.mp congruent)
    have multiple := dvd_mul_of_dvd_left coefficientDvd (coordinate.val : Int)
    have rearrange : (target : Int) - ↑(offset + coefficient * coordinate.val) +
        (coefficient : Int) * coordinate.val = (target : Int) - offset := by
      push_cast
      omega
    rw [← rearrange]
    exact dvd_add difference multiple
  · rintro ⟨multiplier, equal⟩
    let input : Int := Nat.gcdB order coefficient * multiplier
    let representative := (input % (order : Int)).toNat
    have positive : 0 < (order : Int) := Int.natCast_pos.mpr (addOrderOf_pos point)
    have castRepresentative : (representative : Int) = input % (order : Int) :=
      Int.toNat_of_nonneg (Int.emod_nonneg input positive.ne')
    have bounded : representative < order := by
      apply Int.ofNat_lt.mp
      rw [castRepresentative]
      exact Int.emod_lt_of_pos input positive
    have bezout : (divisor : Int) = (order : Int) * Nat.gcdA order coefficient +
        (coefficient : Int) * Nat.gcdB order coefficient := Nat.gcd_eq_gcd_ab order coefficient
    have difference : (order : Int) ∣ (target : Int) - (offset + (coefficient : Int) * input) := by
      use Nat.gcdA order coefficient * multiplier
      calc
        (target : Int) - (offset + (coefficient : Int) * input) =
            (target : Int) - offset - coefficient * input := by omega
        _ = (divisor : Int) * multiplier - coefficient * input := by rw [equal]
        _ = (order : Int) * (Nat.gcdA order coefficient * multiplier) := by
          simp only [input, bezout, add_mul, mul_assoc, add_sub_cancel_right]
    have reduced : (representative : Int) ≡ input [ZMOD (order : Int)] := by
      rw [castRepresentative]
      exact Int.mod_modEq _ _
    have congruent : offset + coefficient * representative ≡ target [MOD order] := by
      apply Int.natCast_modEq_iff.mp
      simpa only [Int.natCast_add, Int.natCast_mul] using
        ((reduced.mul_left (coefficient : Int)).add_left (offset : Int)).trans
          (Int.modEq_of_dvd difference)
    exact ⟨⟨representative, bounded⟩, (point_equation_iff point offset coefficient representative target).mpr congruent⟩

theorem affine_equal_iff (point shift : G) (coefficient first second : Nat) :
    shift + coefficient • (first • point) = shift + coefficient • (second • point) ↔
      first ≡ second [MOD addOrderOf point / Nat.gcd (addOrderOf point) coefficient] := by
  have commute (coordinate : Nat) : coefficient • (coordinate • point) = coordinate • (coefficient • point) := by
    rw [← mul_nsmul, ← mul_nsmul, Nat.mul_comm]
  rw [add_left_cancel_iff, commute first, commute second, nsmul_eq_nsmul_iff_modEq, scaled_order]

theorem congruence_fiber_card (period blocks coordinate : Nat) (positive : 0 < period) :
    Nat.card {index : Fin (period * blocks) // index.val ≡ coordinate [MOD period]} = blocks := by
  have residueBound : coordinate % period < period := Nat.mod_lt _ positive
  let place (index : Fin blocks) :
      {entry : Fin (period * blocks) // entry.val ≡ coordinate [MOD period]} :=
    ⟨⟨period * index.val + coordinate % period, by
      have next : period * index.val + coordinate % period < period * (index.val + 1) := by
        rw [Nat.mul_succ]
        omega
      exact next.trans_le (Nat.mul_le_mul_left period index.isLt)⟩, by
      change (period * index.val + coordinate % period) % period = coordinate % period
      rw [Nat.add_comm, Nat.add_mul_mod_self_left, Nat.mod_mod]⟩
  have injective : Function.Injective place := by
    intro a b same
    have equality := congrArg (fun entry : {entry : Fin (period * blocks) // entry.val ≡ coordinate [MOD period]} =>
      entry.val.val) same
    change period * a.val + coordinate % period = period * b.val + coordinate % period at equality
    exact Fin.ext (mul_left_cancel₀ positive.ne' (Nat.add_right_cancel equality))
  have surjective : Function.Surjective place := by
    rintro ⟨entry, congruent⟩
    have bounded : entry.val / period < blocks := (Nat.div_lt_iff_lt_mul positive).2
      (by simpa only [Nat.mul_comm] using entry.isLt)
    refine ⟨⟨entry.val / period, bounded⟩, Subtype.ext (Fin.ext ?_)⟩
    change period * (entry.val / period) + coordinate % period = entry.val
    change entry.val % period = coordinate % period at congruent
    rw [← congruent, Nat.add_comm, Nat.mod_add_div]
  exact (Nat.card_congr (Equiv.ofBijective place ⟨injective, surjective⟩).symm).trans (Nat.card_fin blocks)

theorem affine_fiber_card (point shift : G) (coefficient reference : Nat) :
    Nat.card {coordinate : Fin (addOrderOf point) //
        shift + coefficient • (coordinate.val • point) = shift + coefficient • (reference • point)} =
      Nat.gcd (addOrderOf point) coefficient := by
  let order := addOrderOf point
  let blocks := Nat.gcd order coefficient
  let period := order / blocks
  have positive : 0 < period := by
    change 0 < addOrderOf point / Nat.gcd (addOrderOf point) coefficient
    rw [← scaled_order point coefficient]
    exact addOrderOf_pos (coefficient • point)
  have size : period * blocks = order := Nat.div_mul_cancel (Nat.gcd_dvd_left _ _)
  have exactCount := congruence_fiber_card period blocks reference positive
  rw [size] at exactCount
  exact (Nat.card_congr (Equiv.subtypeEquivRight
    (fun coordinate : Fin order => affine_equal_iff point shift coefficient coordinate.val reference))).trans exactCount

theorem point_equation_card (point : G) (offset coefficient target : Nat) :
    Nat.card {coordinate : Fin (addOrderOf point) //
      offset • point + coefficient • (coordinate.val • point) = target • point} =
        if (Nat.gcd (addOrderOf point) coefficient : Int) ∣ (target : Int) - offset
        then Nat.gcd (addOrderOf point) coefficient else 0 := by
  by_cases divisible : (Nat.gcd (addOrderOf point) coefficient : Int) ∣ (target : Int) - offset
  · rw [ite_eq_left divisible]
    obtain ⟨reference, equal⟩ := (point_equation_solvable_iff point offset coefficient target).mpr divisible
    rw [← equal]
    exact affine_fiber_card point (offset • point) coefficient reference.val
  · rw [ite_eq_right divisible]
    let : IsEmpty {coordinate : Fin (addOrderOf point) //
      offset • point + coefficient • (coordinate.val • point) = target • point} :=
      ⟨fun coordinate => divisible ((point_equation_solvable_iff point offset coefficient target).mp
        ⟨coordinate.val, coordinate.property⟩)⟩
    exact Nat.card_of_isEmpty

theorem affine_injective_iff (point shift : G) (coefficient : Nat) :
    Function.Injective (fun coordinate : Fin (addOrderOf point) => shift + coefficient • (coordinate.val • point)) ↔
      (addOrderOf point).Coprime coefficient := by
  constructor
  · intro injective
    let zero : Fin (addOrderOf point) := ⟨0, addOrderOf_pos point⟩
    let sample :
        {coordinate : Fin (addOrderOf point) //
          shift + coefficient • (coordinate.val • point) = shift + coefficient • ((0 : Nat) • point)} :=
      ⟨zero, rfl⟩
    have singleton : Nat.card {coordinate : Fin (addOrderOf point) //
          shift + coefficient • (coordinate.val • point) = shift + coefficient • ((0 : Nat) • point)} = 1 :=
      Nat.card_eq_one_iff_exists.mpr ⟨sample, fun other => Subtype.ext (injective other.property)⟩
    rw [affine_fiber_card] at singleton
    exact singleton
  · intro unit a b equal
    have congruent := (affine_equal_iff point shift coefficient a.val b.val).mp equal
    rw [unit, Nat.div_one] at congruent
    exact Fin.ext (by simpa only [Nat.ModEq, Nat.mod_eq_of_lt a.isLt, Nat.mod_eq_of_lt b.isLt] using congruent)

open scoped Classical in
theorem zero_coefficient_card (point shift target : G) :
    Nat.card {coordinate : Fin (addOrderOf point) // shift + (0 : Nat) • (coordinate.val • point) = target} =
      if shift = target then addOrderOf point else 0 := by
  by_cases equal : shift = target
  · subst target
    rw [ite_eq_left rfl]
    simpa only [zero_nsmul, add_zero, Nat.gcd_zero_right] using affine_fiber_card point shift 0 0
  · rw [ite_eq_right equal]
    let : IsEmpty {coordinate : Fin (addOrderOf point) //
        shift + (0 : Nat) • (coordinate.val • point) = target} :=
      ⟨fun coordinate => equal (by simpa only [zero_nsmul, add_zero] using coordinate.property)⟩
    exact Nat.card_of_isEmpty

end Cryptopals.CyclicAffineFibers
