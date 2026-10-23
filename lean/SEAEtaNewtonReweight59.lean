import SEAEtaClearedNewton59
import SEAEtaWeightedNewtonSpecialization

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Remove the cyclic norm's common t phase and descend t^ell to q.
Newton's identities then have exactly the carry shift used by the source. -/
namespace Cryptopals.SEAEtaNewtonReweight59

open SEAEtaPhase SEAEtaClearedNewton59 SEAEtaClearedPowerSums59

def carry (ell weight i j : Nat) : Nat := i*weight/ell-j*weight/ell-(i-j)*weight/ell

theorem remainder_carry (ell weight i j : Nat) (positive : 0<ell) (inside : j ≤ i) :
    (j*weight)%ell+((i-j)*weight)%ell=(i*weight)%ell+ell*carry ell weight i j := by
  have valid := (newton_weight_carry ell weight i j positive inside).2
  have quotient : i*weight/ell=j*weight/ell+(i-j)*weight/ell+carry ell weight i j := by
    dsimp [carry]
    omega
  have multiplied := congrArg (fun n : Nat => ell*n) quotient
  have split : i*weight=j*weight+(i-j)*weight := by rw [← Nat.add_mul,Nat.add_sub_of_le inside]
  have whole := Nat.mod_add_div (i*weight) ell
  have left := Nat.mod_add_div (j*weight) ell
  have right := Nat.mod_add_div ((i-j)*weight) ell
  nlinarith only [whole,left,right,multiplied,split]

theorem expanded_product {R : Type*} [CommRing R]
    (ell weight i j : Nat) (positive : 0<ell) (inside : j ≤ i) (A B : PowerSeries R) :
    ((PowerSeries.expand ell (Nat.ne_of_gt positive) A)*PowerSeries.X^((weight*j)%ell))*
      ((PowerSeries.expand ell (Nat.ne_of_gt positive) B)*PowerSeries.X^((weight*(i-j))%ell)) =
    (PowerSeries.expand ell (Nat.ne_of_gt positive) (A*B*PowerSeries.X^(carry ell weight i j)))*
      PowerSeries.X^((weight*i)%ell) := by
  have remainders : (weight*j)%ell+(weight*(i-j))%ell =
      (weight*i)%ell+ell*carry ell weight i j := by
    simpa only [Nat.mul_comm] using remainder_carry ell weight i j positive inside
  calc
    _=((PowerSeries.expand ell (Nat.ne_of_gt positive) A)*
      (PowerSeries.expand ell (Nat.ne_of_gt positive) B))*
        PowerSeries.X^((weight*j)%ell+(weight*(i-j))%ell) := by rw [pow_add]; ring
    _=((PowerSeries.expand ell (Nat.ne_of_gt positive) A)*
      (PowerSeries.expand ell (Nat.ne_of_gt positive) B))*
        PowerSeries.X^((weight*i)%ell+ell*carry ell weight i j) := by rw [remainders]
    _=_ := by simp only [map_mul,map_pow,PowerSeries.expand_X,pow_add,← pow_mul]; ring

theorem series_expand_injective {R : Type*} [CommRing R] (ell : Nat) (positive : 0<ell) :
    Function.Injective (PowerSeries.expand (R := R) ell (Nat.ne_of_gt positive)) := by
  intro A B equal
  apply PowerSeries.ext
  intro n
  have coefficient := congrArg (PowerSeries.coeff (ell*n)) equal
  simpa only [PowerSeries.coeff_expand_mul] using coefficient

theorem integral_normalized_newton {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) (i : Nat) (within : i≤ell+1) :
    (i : PowerSeries Int)*recoverySeries ell weight positive unit scale reciprocal i =
      -(∑ j ∈ Finset.range i, recoverySeries ell weight positive unit scale reciprocal j *
        normalizedPowerSum ell weight unit scale reciprocal (i-j)*PowerSeries.X^(carry ell weight i j)) := by
  classical
  let f := PowerSeries.expand (R := Int) ell (Nat.ne_of_gt positive)
  apply series_expand_injective ell positive
  apply mul_right_cancel₀ (pow_ne_zero ((weight*i)%ell) (PowerSeries.X_ne_zero : (PowerSeries.X : PowerSeries Int)≠0))
  change f _*PowerSeries.X^((weight*i)%ell)=f _*PowerSeries.X^((weight*i)%ell)
  calc
    _=(i : PowerSeries Int)*(f (recoverySeries ell weight positive unit scale reciprocal i)*
      PowerSeries.X^((weight*i)%ell)) := by rw [map_mul,map_natCast]; ring
    _=(i : PowerSeries Int)*normSeries ell weight positive unit scale reciprocal i := by
      rw [← norm_series_expansion zeta ell weight positive primitive unit scale reciprocal i within]
    _=-(∑ j ∈ Finset.range i, normSeries ell weight positive unit scale reciprocal j *
      clearedPowerSum ell weight positive unit scale reciprocal (i-j)) :=
        integral_cleared_newton zeta ell weight positive primitive unit scale reciprocal i within
    _=-(∑ j ∈ Finset.range i,
      f (recoverySeries ell weight positive unit scale reciprocal j *
        normalizedPowerSum ell weight unit scale reciprocal (i-j)*PowerSeries.X^(carry ell weight i j))*
          PowerSeries.X^((weight*i)%ell)) := by
      congr 1
      apply Finset.sum_congr rfl
      intro j member
      have before := Finset.mem_range.mp member
      rw [norm_series_expansion zeta ell weight positive primitive unit scale reciprocal j (by omega)]
      exact expanded_product ell weight i j positive before.le _ _
    _=_ := by simp only [map_neg,map_sum,Finset.sum_mul,neg_mul]

theorem integral_normalized_cell {F : Type*} [Field F] [CharZero F]
    (zeta : Fˣ) (ell weight : Nat) (positive : 0<ell) (primitive : IsPrimitiveRoot zeta ell)
    (unit : Nat → Int) (scale : Int) (reciprocal : PowerSeries Int) (i n : Nat) (within : i≤ell+1) :
    (i : Int)*PowerSeries.coeff n (recoverySeries ell weight positive unit scale reciprocal i) =
      -(∑ j : Fin i, SEAEtaWeightedNewtonSpecialization.weightedTerm
        (fun k m => PowerSeries.coeff m (normalizedPowerSum ell weight unit scale reciprocal k))
        (fun k m => PowerSeries.coeff m (recoverySeries ell weight positive unit scale reciprocal k))
        (fun k => k*weight/ell) i j.val n) := by
  classical
  have coefficient := congrArg (PowerSeries.coeff n)
    (integral_normalized_newton zeta ell weight positive primitive unit scale reciprocal i within)
  have left : PowerSeries.coeff n ((i : PowerSeries Int)*recoverySeries ell weight positive unit scale reciprocal i) =
      (i : Int)*PowerSeries.coeff n (recoverySeries ell weight positive unit scale reciprocal i) := by
    change PowerSeries.coeff n (PowerSeries.C (i:Int)*_)=_
    exact PowerSeries.coeff_C_mul _ _ _
  rw [left,map_neg,map_sum] at coefficient
  have term (j : Nat) : PowerSeries.coeff n (recoverySeries ell weight positive unit scale reciprocal j *
      normalizedPowerSum ell weight unit scale reciprocal (i-j)*PowerSeries.X^(carry ell weight i j)) =
      SEAEtaWeightedNewtonSpecialization.weightedTerm
        (fun k m => PowerSeries.coeff m (normalizedPowerSum ell weight unit scale reciprocal k))
        (fun k m => PowerSeries.coeff m (recoverySeries ell weight positive unit scale reciprocal k))
        (fun k => k*weight/ell) i j n := by
    rw [PowerSeries.coeff_mul_X_pow']
    dsimp only [SEAEtaWeightedNewtonSpecialization.weightedTerm,carry]
    by_cases guard : i*weight/ell-j*weight/ell-(i-j)*weight/ell≤n
    · simp only [guard,ite_true]
      rw [PowerSeries.coeff_mul,Finset.Nat.sum_antidiagonal_eq_sum_range_succ_mk]
    · simp only [guard,ite_false]
  simp_rw [term] at coefficient
  rw [Fin.sum_univ_eq_sum_range (fun j : Nat => SEAEtaWeightedNewtonSpecialization.weightedTerm
    (fun k m => PowerSeries.coeff m (normalizedPowerSum ell weight unit scale reciprocal k))
    (fun k m => PowerSeries.coeff m (recoverySeries ell weight positive unit scale reciprocal k))
    (fun k => k*weight/ell) i j n) i]
  exact coefficient

end Cryptopals.SEAEtaNewtonReweight59
