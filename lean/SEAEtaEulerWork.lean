import SEAEtaEulerBounds

set_option autoImplicit false

open scoped PowerSeries.WithPiTopology

/-! Complete pentagonal-seed arithmetic. The lower exponent is recomputed
inside each entered body, and the final failed guard is paid. Every
prefix value and unreduced index is bounded from the allocated precision. -/
namespace Cryptopals.SEAEtaEulerWork

open SEAEtaSourceLoop SEAEtaEulerBounds
open SEASeriesReductionWork EuclideanWorkBound

def unit (precision : Nat) : Nat := (2*bits precision+1)^2

def lowerCost (k : Nat) : Nat :=
  divisionCharge 3 k+divisionCharge (3*k) 1+
    divisionCharge k (3*k-1)+divisionCharge (k*(3*k-1)) 2

def upperCost (k : Nat) : Nat :=
  divisionCharge 3 k+divisionCharge (3*k) 1+
    divisionCharge k (3*k+1)+divisionCharge (k*(3*k+1)) 2

def writeCost (precision k exponent : Nat) : Nat :=
  divisionCharge exponent precision+2+
    if exponent<precision then divisionCharge k 2+exponent.size+3 else 0

def guardCost (precision k : Nat) : Nat := lowerCost k+divisionCharge (lowerExponent k) precision+3

def bodyCost (precision k : Nat) : Nat :=
  lowerCost k+upperCost k+writeCost precision k (lowerExponent k)+
    writeCost precision k (upperExponent k)+divisionCharge k 1+8

def visitBudget (precision : Nat) : Nat := 20*unit precision+2*bits precision+32

def work (precision : Nat) : Nat :=
  precision+5+(∑ j∈Finset.range (rounds precision),(guardCost precision (j+1)+bodyCost precision (j+1)))+
    guardCost precision (cutoff precision)

def budget (precision : Nat) : Nat := precision+5+(rounds precision+1)*visitBudget precision

structure Report where
  values : List Int
  work : Nat

def compute (precision : Nat) : Report :=
  ⟨List.ofFn (fun n : Fin precision => whileCell precision n),work precision⟩

theorem charge_le (precision left right : Nat)
    (hl : left≤10*precision+1) (hr : right≤10*precision+1) : divisionCharge left right≤unit precision := by
  have cap : 10*precision+1<2^(10*precision+1).size := Nat.size_le.mp (le_refl _)
  exact division_charge_bound left right (bits precision) (hl.trans_lt cap) (hr.trans_lt cap)

theorem exponent_costs (precision k : Nat) (positive : 0<precision) (reached : k≤cutoff precision) :
    lowerCost k≤4*unit precision ∧ upperCost k≤4*unit precision := by
  obtain ⟨hk,hthree,hminus,hplus,hpl,hpu,_,_,_⟩ := all_temporaries precision k positive reached
  have three := charge_le precision 3 k (by omega) hk
  have add := charge_le precision (3*k) 1 hthree (by omega)
  have lower := charge_le precision k (3*k-1) hk hminus
  have upper := charge_le precision k (3*k+1) hk hplus
  have lowerDivision := charge_le precision (k*(3*k-1)) 2 hpl (by omega)
  have upperDivision := charge_le precision (k*(3*k+1)) 2 hpu (by omega)
  unfold lowerCost upperCost
  omega

theorem write_cost (precision k exponent : Nat) (positive : 0<precision)
    (reached : k≤cutoff precision) (he : exponent≤10*precision+1) :
    writeCost precision k exponent≤2*unit precision+bits precision+5 := by
  have index := (all_temporaries precision k positive reached).1
  have compared := charge_le precision exponent precision he (by omega)
  have parity := charge_le precision k 2 index (by omega)
  have height : exponent.size≤bits precision := Nat.size_le_size he
  unfold writeCost
  split <;> omega

theorem guard_cost (precision k : Nat) (positive : 0<precision) (reached : k≤cutoff precision) :
    guardCost precision k≤5*unit precision+3 := by
  have formula := (exponent_costs precision k positive reached).1
  have raw := all_temporaries precision k positive reached
  have compared := charge_le precision (lowerExponent k) precision raw.2.2.2.2.2.2.1 (by omega)
  unfold guardCost
  omega

theorem body_cost (precision k : Nat) (positive : 0<precision) (reached : k≤cutoff precision) :
    bodyCost precision k≤13*unit precision+2*bits precision+18 := by
  obtain ⟨_,_,_,_,_,_,hl,hu,_⟩ := all_temporaries precision k positive reached
  have formula := exponent_costs precision k positive reached
  have first := write_cost precision k (lowerExponent k) positive reached hl
  have second := write_cost precision k (upperExponent k) positive reached hu
  have next := charge_le precision k 1 (all_temporaries precision k positive reached).1 (by omega)
  unfold bodyCost
  omega

theorem complete_cost (precision : Nat) (positive : 0<precision) : (compute precision).work≤budget precision := by
  have each (j : Nat) (inside : j∈Finset.range (rounds precision)) :
      guardCost precision (j+1)+bodyCost precision (j+1)≤visitBudget precision := by
    have reached : j+1≤cutoff precision := by have := Finset.mem_range.mp inside; unfold rounds at this; omega
    have guard := guard_cost precision (j+1) positive reached
    have body := body_cost precision (j+1) positive reached
    unfold visitBudget
    omega
  have summed := Finset.sum_le_sum each
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul] at summed
  have last := guard_cost precision (cutoff precision) positive (le_refl _)
  simp only [compute,work,budget]
  unfold visitBudget at *
  nlinarith

theorem output_length (precision : Nat) : (compute precision).values.length=precision := List.length_ofFn

theorem coefficient (precision n : Nat) (inside : n<precision) :
    (compute precision).values.getD n 0=whileCell precision n := by
  rw [List.getD_eq_getElem _ _ (by rw [output_length]; exact inside)]
  exact List.getElem_ofFn _

theorem output_bits (precision : Nat) : Bounded (compute precision).values 1 := by
  intro value member
  obtain ⟨index,rfl⟩ := List.mem_ofFn.mp member
  exact while_bits precision index

theorem constant_one (precision : Nat) (positive : 0<precision) : (compute precision).values.getD 0 0=1 := by
  rw [coefficient precision 0 positive,SEAEtaEulerBounds.constant_one precision positive]

theorem nonempty (precision : Nat) (positive : 0<precision) : (compute precision).values≠[] := by
  intro empty
  have size := output_length precision
  rw [empty,List.length_nil] at size
  omega

theorem formal_coefficient {R : Type*} [CommRing R] (precision n : Nat)
    (positive : 0<precision) (inside : n<precision) :
    ((compute precision).values.getD n 0 : R)=PowerSeries.coeff n (PowerSeries.pentagonalSeries R) := by
  rw [coefficient precision n inside]
  exact while_cell_cast precision n positive inside

theorem euler_product_coefficient {R : Type*} [CommRing R] [TopologicalSpace R] [T2Space R]
    (precision n : Nat) (positive : 0<precision) (inside : n<precision) :
    ((compute precision).values.getD n 0 : R)=PowerSeries.coeff n
      (∏' k : Nat,(1-PowerSeries.X^(k+1) : PowerSeries R)) := by
  rw [coefficient precision n inside]
  exact while_cell_euler_product precision n positive inside

theorem guard_count (precision : Nat) (positive : 0<precision) : rounds precision+1=cutoff precision :=
  (cutoff_successor precision positive).symm

def writes (precision : Nat) : Nat :=
  ∑ j∈Finset.range (rounds precision),(1+(if upperExponent (j+1)<precision then 1 else 0))

theorem writes_bound (precision : Nat) : rounds precision≤writes precision ∧ writes precision≤2*rounds precision := by
  have lower := Finset.sum_le_sum (s := Finset.range (rounds precision))
    (f := fun _ => (1 : Nat)) (g := fun j => 1+(if upperExponent (j+1)<precision then 1 else 0))
    (by intro j _; split <;> omega)
  have upper := Finset.sum_le_sum (s := Finset.range (rounds precision))
    (f := fun j => 1+(if upperExponent (j+1)<precision then 1 else 0)) (g := fun _ => (2 : Nat))
    (by intro j _; split <;> omega)
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,mul_one] at lower upper
  constructor
  · simpa only [writes,Nat.cast_id] using lower
  · simpa only [writes,Nat.cast_id,Nat.mul_comm] using upper

end Cryptopals.SEAEtaEulerWork
