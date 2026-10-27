import SEASeriesDotWork
import SEASeriesReductionWork
import SEAEtaPhase

set_option autoImplicit false

/-! Integer inverse-series coefficient and every-prefix envelopes. The
geometric majorant is derived from the input coefficients, rather than
assuming a bound on the already computed inverse. Its binary height is
linear in precision, which matters for the integer eta/Newton route. -/
namespace Cryptopals.SEASeriesInverseBounds

open SEAEtaPhase SEASeriesReductionWork

theorem finite_sum_absolute {α : Type*} (indices : Finset α) (f : α→Int) :
    (∑ i∈indices, f i).natAbs≤∑ i∈indices, (f i).natAbs := by
  classical
  induction indices using Finset.induction_on with
  | empty => simp
  | @insert i rest outside ih =>
      rw [Finset.sum_insert outside,Finset.sum_insert outside]
      have triangle := Int.natAbs_add_le (f i) (∑ j∈rest, f j)
      omega

theorem geometric_total (majorant count : Nat) :
    (∑ i∈Finset.range count, majorant*(majorant+1)^i)+1=(majorant+1)^count := by
  induction count with
  | zero => simp
  | succ count ih => rw [Finset.sum_range_succ,pow_succ]; nlinarith

theorem reversed_geometric_total (majorant count : Nat) :
    (∑ i∈Finset.range count, majorant*(majorant+1)^(count-1-i))+1=(majorant+1)^count := by
  have reflected := Finset.sum_range_reflect (fun i => majorant*(majorant+1)^i) count
  rw [reflected]
  exact geometric_total majorant count

theorem coefficient_majorant (unit : Nat→Int) (majorant : Nat)
    (bounded : ∀ n, (unit n).natAbs≤majorant) (n : Nat) :
    (inverseUnitCoefficient unit n).natAbs≤(majorant+1)^n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
      cases n with
      | zero => simp only [inverseUnitCoefficient,Int.natAbs_one,pow_zero,le_refl]
      | succ m =>
          rw [inverse_unit_source_succ,Int.natAbs_neg]
          have absolute := finite_sum_absolute (Finset.range (m+1))
            (fun i => unit (i+1)*inverseUnitCoefficient unit (m-i))
          have terms := Finset.sum_le_sum (fun i (member : i∈Finset.range (m+1)) =>
            show (unit (i+1)*inverseUnitCoefficient unit (m-i)).natAbs≤majorant*(majorant+1)^(m-i) from by
              rw [Int.natAbs_mul]
              exact Nat.mul_le_mul (bounded (i+1)) (ih (m-i) (by omega)))
          have exactSum := reversed_geometric_total majorant (m+1)
          simp only [Nat.add_sub_cancel_right] at exactSum
          exact absolute.trans (terms.trans (by omega))

theorem binary_base (inputBits : Nat) : 2^inputBits+1≤2^(inputBits+1) := by
  rw [pow_succ]
  have positive := Nat.two_pow_pos inputBits
  omega

theorem coefficient_power_bound (unit : Nat→Int) (inputBits n : Nat)
    (bounded : ∀ i, (unit i).natAbs.size≤ inputBits) :
    (inverseUnitCoefficient unit n).natAbs≤2^((inputBits+1)*n) := by
  have majorant := coefficient_majorant unit (2^inputBits)
    (fun i => (Nat.size_le.mp (bounded i)).le) n
  have powers := Nat.pow_le_pow_left (binary_base inputBits) n
  rw [← pow_mul] at powers
  exact majorant.trans powers

theorem coefficient_bits (unit : Nat→Int) (inputBits n : Nat)
    (bounded : ∀ i, (unit i).natAbs.size≤ inputBits) :
    (inverseUnitCoefficient unit n).natAbs.size≤(inputBits+1)*n+1 := by
  have lower := coefficient_power_bound unit inputBits n bounded
  apply Nat.size_le.mpr
  rw [pow_succ]
  have positive := Nat.two_pow_pos ((inputBits+1)*n)
  omega

noncomputable def terms (unit : Nat→Int) (n : Nat) : List (Int×Int) :=
  List.ofFn (fun i : Fin n => (unit (i+1),inverseUnitCoefficient unit (n-1-i)))

theorem terms_length (unit : Nat→Int) (n : Nat) : (terms unit n).length=n := List.length_ofFn

theorem dot_mass (pairs : List (Int×Int)) :
    SEASeriesDotWork.mass pairs=(pairs.map (fun pair => (pair.1*pair.2).natAbs)).sum := by
  induction pairs with
  | nil => rfl
  | cons pair rest ih => rcases pair with ⟨a,b⟩; simp only [SEASeriesDotWork.mass,List.map_cons,List.sum_cons,ih]

theorem terms_majorant (unit : Nat→Int) (majorant n : Nat)
    (bounded : ∀ i, (unit i).natAbs≤majorant) :
    SEASeriesDotWork.mass (terms unit n)+1≤(majorant+1)^n := by
  rw [dot_mass,terms,List.map_ofFn,List.sum_ofFn]
  have each := Finset.sum_le_sum (fun i (_ : i∈(Finset.univ : Finset (Fin n))) =>
    show (unit (i+1)*inverseUnitCoefficient unit (n-1-i)).natAbs≤majorant*(majorant+1)^(n-1-i) from by
      rw [Int.natAbs_mul]
      exact Nat.mul_le_mul (bounded (i+1)) (coefficient_majorant unit majorant bounded _))
  have geometric := reversed_geometric_total majorant n
  rw [← Fin.sum_univ_eq_sum_range (fun i => majorant*(majorant+1)^(n-1-i)) n] at geometric
  dsimp only [Function.comp_apply] at *
  omega

theorem terms_binary_bound (unit : Nat→Int) (inputBits n : Nat)
    (bounded : ∀ i, (unit i).natAbs.size≤ inputBits) :
    SEASeriesDotWork.mass (terms unit n)<2^((inputBits+1)*n) := by
  have majorant := terms_majorant unit (2^inputBits) n (fun i => (Nat.size_le.mp (bounded i)).le)
  have powers := Nat.pow_le_pow_left (binary_base inputBits) n
  rw [← pow_mul] at powers
  omega

theorem partial_bits (unit : Nat→Int) (inputBits n prefixCount : Nat)
    (bounded : ∀ i, (unit i).natAbs.size≤ inputBits) :
    (SEASeriesDotWork.run ((terms unit n).take prefixCount) 0).value.natAbs.size≤(inputBits+1)*n := by
  apply SEASeriesDotWork.prefix_bits _ ((terms unit n).drop prefixCount) 0
  simpa only [List.take_append_drop,Int.natAbs_zero,Nat.zero_add] using terms_binary_bound unit inputBits n bounded

theorem source_array_bounds (unit : Nat→Int) (inputBits count : Nat)
    (bounded : ∀ i, (unit i).natAbs.size≤ inputBits) :
    Bounded (collectInverseArray unit count) ((inputBits+1)*count+1) := by
  rw [inverse_array_matches_coefficients]
  intro value member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  have bound := coefficient_bits unit inputBits i bounded
  have index : (i : Nat)≤count := by have := i.isLt; omega
  exact bound.trans (Nat.add_le_add_right (Nat.mul_le_mul_left _ index) _)

theorem finite_input_bounds (values : List Int) (inputBits count : Nat) (bounded : Bounded values inputBits) :
    Bounded (collectInverseArray (fun i => values.getD i 0) count) ((inputBits+1)*count+1) :=
  source_array_bounds _ inputBits count (fun i => getD_bits values inputBits i bounded)

theorem source_read_indices (n i : Nat) (inside : i<n) : 1 ≤ i+1 ∧ i+1≤n ∧ n-1-i<n := by omega

theorem full_partial_bits (unit : Nat→Int) (inputBits n prefixCount : Nat)
    (bounded : ∀ i, (unit i).natAbs.size≤ inputBits) :
    (SEASeriesDotWork.full ((terms unit n).take prefixCount) 0).value.natAbs.size≤(inputBits+1)*n := by
  apply SEASeriesDotWork.full_prefix_bits _ ((terms unit n).drop prefixCount) 0
  simpa only [List.take_append_drop,Int.natAbs_zero,Nat.zero_add] using terms_binary_bound unit inputBits n bounded

end Cryptopals.SEASeriesInverseBounds
