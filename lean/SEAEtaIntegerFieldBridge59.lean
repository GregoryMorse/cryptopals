import SEAEtaIntegerSource59
import SEAEtaCoefficientNaturality59

set_option autoImplicit false
set_option maxHeartbeats 1600000

/-! The completed integer source agrees with the direct field recurrence
on every retained cell. Its successful divisions are derived internally;
the only field premise is the actual Newton denominator domain. -/
namespace Cryptopals.SEAEtaIntegerFieldBridge59

open SEAEtaPhase SEAEtaIntegerSource59 SEAEtaWeightedNewtonSpecialization
open SEAEtaFiniteHostLoop SEAEtaFiniteNewtonLoop SEAEtaCoefficientNaturality59

theorem weighted_term_map_bounded {R S : Type*} [CommRing R] [CommRing S]
    (f : R →+* S) (weights : Nat → Nat) (sums coeff : Nat → Nat → R)
    (mappedCoeff : Nat → Nat → S) (i j n precision : Nat) (inside : n<precision)
    (earlier : ∀ k<precision, f (coeff j k)=mappedCoeff j k) :
    f (weightedTerm sums coeff weights i j n) =
      weightedTerm (fun a b => f (sums a b)) mappedCoeff weights i j n := by
  unfold weightedTerm
  by_cases guard : weights i-weights j-weights (i-j)≤n
  · simp only [guard,ite_true,map_sum,map_mul]
    apply Finset.sum_congr rfl
    intro k member
    have retained : k<precision := by have := Finset.mem_range.mp member; omega
    rw [earlier k retained]
  · simp [guard]

theorem integer_source_matches_field {F : Type*} [Field F]
    (ell s weight precision : Nat) (positive : 0<ell)
    (denominators : ∀ k : Nat, 0<k → k≤ell+1 → (k:F)≠0) :
    ∀ i≤ell+1, ∀ n<precision,
      (sourceCoefficient ell s weight precision positive i n : F) =
        recover (fun a => finiteTargetCell (R := F) ell s weight a precision)
          (fun a => a*weight/ell) i n := by
  classical
  obtain ⟨base,accepted⟩ := integer_source_prefix_complete ell s weight precision positive
  let C := sourceCoefficient ell s weight precision positive
  let sums : Nat → Nat → Int := fun a => finiteTargetCell (R := Int) ell s weight a precision
  let fieldSums : Nat → Nat → F := fun a => finiteTargetCell (R := F) ell s weight a precision
  let W : Nat → Nat := fun a => a*weight/ell
  have sumsMap : (fun a b => (Int.castRingHom F) (sums a b))=fieldSums := by
    funext a b
    exact finite_target_map (Int.castRingHom F) ell s weight a precision b
  intro i
  induction i using Nat.strong_induction_on with
  | h i ih =>
    intro stage n inside
    cases i with
    | zero => simp [recover,base n inside]
    | succ m =>
      have exactInt := checked_divide_exact _ (m+1) _ (accepted (m+1) n (by omega) stage inside)
      rw [host_newton_total_eq_weighted ell weight (m+1) precision n _ _ inside] at exactInt
      have mapped := congrArg (Int.castRingHom F) exactInt
      simp only [map_mul,map_natCast,map_neg,map_sum] at mapped
      have total : (∑ j : Fin (m+1), (Int.castRingHom F) (weightedTerm sums C W (m+1) j.val n)) =
          ∑ j : Fin (m+1), weightedTerm fieldSums (recover fieldSums W) W (m+1) j.val n := by
        apply Finset.sum_congr rfl
        intro j _
        have term := weighted_term_map_bounded (Int.castRingHom F) W sums C (recover fieldSums W)
          (m+1) j.val n precision inside (fun k retained => ih j.val j.isLt (by omega) k retained)
        rw [sumsMap] at term
        exact term
      change ((m+1:Nat):F)*(C (m+1) n:F)=-(∑ j : Fin (m+1),
        (Int.castRingHom F) (weightedTerm sums C W (m+1) j.val n)) at mapped
      rw [total] at mapped
      change (C (m+1) n:F)=recover fieldSums W (m+1) n
      rw [recover]
      apply (eq_div_iff (denominators (m+1) (by omega) stage)).mpr
      rw [mul_comm]
      simpa only [weightedTerm,Nat.cast_add,Nat.cast_one] using mapped

theorem integer_source_matches_characteristic_zero {F : Type*} [Field F] [CharZero F]
    (ell s weight precision : Nat) (positive : 0<ell) (i n : Nat) (stage : i≤ell+1) (inside : n<precision) :
    (sourceCoefficient ell s weight precision positive i n : F) =
      recover (fun a => finiteTargetCell (R := F) ell s weight a precision)
        (fun a => a*weight/ell) i n :=
  integer_source_matches_field ell s weight precision positive
    (fun k nonzero _ => Nat.cast_ne_zero.mpr (by omega)) i stage n inside

theorem integer_source_matches_prime_field (p ell s weight precision : Nat) [Fact (Nat.Prime p)]
    (positive : 0<ell) (large : ell+1<p) (i n : Nat) (stage : i≤ell+1) (inside : n<precision) :
    (sourceCoefficient ell s weight precision positive i n : ZMod p) =
      recover (fun a => finiteTargetCell (R := ZMod p) ell s weight a precision)
        (fun a => a*weight/ell) i n :=
  integer_source_matches_field ell s weight precision positive
    (SEAEtaNewton.prime_field_denominators p (ell+1) large) i stage n inside

end Cryptopals.SEAEtaIntegerFieldBridge59
