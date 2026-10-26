import SchoofSignedArrayWrites
import SchoofSchoolbookWork

set_option autoImplicit false

/-! State-dependent arithmetic work for native signed fixed-array writes
and padded half sums. Multiplication by the sign is charged conservatively;
native += and -= need no extra multiplication. This is an upper projection. -/
namespace Cryptopals.SchoofSignedArrayWork

open IntegerCoefficientMass SchoofIntBridge SchoofSignedArrayWrites SchoofSchoolbookWork

def lookup (values : List Int) (index : Nat) : Int := values[index]?.getD 0

theorem lookup_bound (values : List Int) (index : Nat) : (lookup values index).natAbs ≤ mass values := by
  by_cases within : index < values.length
  · simpa only [lookup,List.getElem?_eq_getElem within,Option.getD_some] using get_bound values index within
  · have outside : values[index]? = none := List.getElem?_eq_none (by omega)
    simp only [lookup,outside,Option.getD_none,Int.natAbs_zero,Nat.zero_le]

def writeCost (values : List Int) : List Int → Nat → Int → Nat
  | [], _, _ => 1
  | coefficient :: rest, offset, multiple =>
      updateCost (lookup values offset) multiple coefficient +
        writeCost (values.set offset (lookup values offset + multiple * coefficient)) rest (offset + 1) multiple

theorem write_cost_fitted (values part : List Int) (offset : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) :
    writeCost values part offset multiple = rowCost values part offset multiple fits := by
  induction part generalizing values offset with
  | nil => rfl
  | cons coefficient rest ih =>
      have within : offset < values.length := by simp only [List.length_cons] at fits; omega
      let updated := addIntegerCoefficient values offset (multiple * coefficient) within
      have remaining : offset + 1 + rest.length ≤ updated.length := by
        simp only [updated,addIntegerCoefficient,List.length_set]
        simp only [List.length_cons] at fits
        omega
      have value : lookup values offset = values.get ⟨offset,within⟩ := by
        simp only [lookup,List.getElem?_eq_getElem within,Option.getD_some,List.get_eq_getElem]
      change updateCost _ multiple coefficient + writeCost _ rest (offset+1) multiple =
        updateCost _ multiple coefficient + rowCost updated rest (offset+1) multiple remaining
      rw [value]
      exact congrArg (fun later => updateCost (values.get ⟨offset,within⟩) multiple coefficient + later)
        (ih updated (offset+1) remaining)

theorem write_cost_bound (values part : List Int) (offset bits : Nat) (multiple : Int)
    (fits : offset + part.length ≤ values.length) (signBound : multiple.natAbs < 2 ^ bits)
    (partBound : mass part < 2 ^ bits) (envelope : mass values + multiple.natAbs * mass part < 2 ^ bits) :
    writeCost values part offset multiple ≤ part.length * updateBudget bits + 1 := by
  rw [write_cost_fitted values part offset multiple fits]
  exact row_cost_bound values part offset bits multiple fits signBound partBound envelope

def sumCost (left right : List Int) : Nat :=
  ((List.range (max left.length right.length)).map
    (fun index => charge (lookup left index) (lookup right index) + 5)).sum + 1

theorem sum_map_bound (indices : List Nat) (cost : Nat → Nat) (bound : Nat)
    (bounded : ∀ index ∈ indices, cost index ≤ bound) :
    (indices.map cost).sum ≤ indices.length * bound := by
  induction indices with
  | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,le_refl]
  | cons index rest ih =>
      have first := bounded index List.mem_cons_self
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem _ member))
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem sum_cost_bound (left right : List Int) (bits : Nat)
    (leftBound : mass left < 2 ^ bits) (rightBound : mass right < 2 ^ bits) :
    sumCost left right ≤ max left.length right.length * updateBudget bits + 1 := by
  have each : ∀ index ∈ List.range (max left.length right.length),
      charge (lookup left index) (lookup right index) + 5 ≤ updateBudget bits := by
    intro index _
    have charged := charge_bound (lookup left index) (lookup right index) bits
      ((lookup_bound left index).trans_lt leftBound) ((lookup_bound right index).trans_lt rightBound)
    unfold updateBudget
    omega
  have total := sum_map_bound (List.range (max left.length right.length))
    (fun index => charge (lookup left index) (lookup right index) + 5) (updateBudget bits) each
  simpa only [sumCost,List.length_range] using Nat.add_le_add_right total 1

theorem sum_prefix_mass (left right : List Int) (count : Nat) :
    mass ((SchoofTorsionRing.addCoefficientLists left right).take count) ≤ mass left + mass right :=
  (mass_take _ count).trans (mass_add left right)

theorem convolution_cost_at_bits (skip : Bool) (left right : List Int) (bits : Nat)
    (leftBound : mass left < 2 ^ bits) (rightBound : mass right < 2 ^ bits)
    (productBound : mass left * mass right < 2 ^ bits) :
    convolutionCost skip left right ≤ left.length * (right.length * updateBudget bits + 4) + 1 := by
  cases left with
  | nil => exact Nat.zero_le _
  | cons first rest =>
      cases right with
      | nil => exact Nat.zero_le _
      | cons second others =>
          exact rows_cost_bound skip (List.replicate (rest.length+others.length+1) 0)
            (first::rest) (second::others) 0 bits (by simp only [List.length_replicate,List.length_cons]; omega)
            leftBound rightBound (by simpa only [mass_replicate_zero,Nat.zero_add] using productBound)

end Cryptopals.SchoofSignedArrayWork
