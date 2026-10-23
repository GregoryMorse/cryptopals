import SEAEtaFiniteHostLoop
import SEAEtaGeneratedRelation59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The manual finite eta arithmetic commutes with arbitrary coefficient
ring homomorphisms. In particular the same source cells can be compared
over the integers, rationals, complex numbers and admissible prime fields. -/
namespace Cryptopals.SEAEtaCoefficientNaturality59

open SEAEtaPhase SEAEtaPowerStreams SEAEtaJTriangular SEAEtaJExtraction
open SEAEtaSubstitution SEAEtaFormalUnit SEAEtaJUnit SEAEtaFiniteHostLoop

variable {R S : Type*} [CommRing R] [CommRing S]

theorem convolution_map (f : R →+* S) (left right : Nat → R) (n : Nat) :
    f (convolutionCoefficient left right n) =
      convolutionCoefficient (fun k => f (left k)) (fun k => f (right k)) n := by
  simp [convolutionCoefficient]

theorem power_stream_map (f : R →+* S) (base : Nat → R) (i n : Nat) :
    f (powerStream base i n) = powerStream (fun k => f (base k)) i n := by
  induction i generalizing n with
  | zero => simp [powerStream, oneStream]
  | succ i ih =>
    simp only [powerStream, convolution_map]
    apply Finset.sum_congr rfl
    intro k _
    exact congrArg (fun x : S => x * f (base (n - k))) (ih k)

theorem finite_prefix_map (f : R →+* S) (base : Nat → R) (precision n : Nat) :
    f (finitePrefix base precision n) = finitePrefix (fun k => f (base k)) precision n := by
  by_cases inside : n < precision <;> simp [finitePrefix, inside]

theorem finite_power_map (f : R →+* S) (base : Nat → R) (precision i n : Nat) :
    f (finitePowerStream base precision i n) =
      finitePowerStream (fun k => f (base k)) precision i n := by
  simp only [finite_power_stream_exact]
  by_cases inside : n < precision
  · simp [finitePrefix, inside, power_stream_map]
  · simp [finitePrefix, inside]

theorem inverse_unit_map (f : R →+* S) (unit : Nat → R) (n : Nat) :
    f (inverseUnitCoefficient unit n) = inverseUnitCoefficient (fun k => f (unit k)) n := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    cases n with
    | zero => simp [inverseUnitCoefficient]
    | succ n =>
      simp only [inverseUnitCoefficient, map_neg, map_sum, map_mul]
      congr 1
      apply Finset.sum_congr rfl
      intro j _
      rw [ih j j.isLt]

theorem normalized_cell_map (f : R →+* S) (unit coefficients : Nat → R) (weight n : Nat) :
    f (normalizedPolynomialCell unit coefficients weight n) =
      normalizedPolynomialCell (fun k => f (unit k)) (fun k => f (coefficients k)) weight n := by
  simp [normalizedPolynomialCell, power_stream_map]

theorem extracted_prefix_map (f : R →+* S) (unit target : Nat → R) (weight steps n : Nat) :
    f (extractedPrefix unit target weight steps n) =
      extractedPrefix (fun k => f (unit k)) (fun k => f (target k)) weight steps n := by
  induction steps generalizing n with
  | zero => simp [extractedPrefix]
  | succ steps ih =>
    by_cases same : n = steps
    · subst n
      simp only [extractedPrefix, Function.update_self, map_sub, normalized_cell_map]
      congr 1
      congr 1
      funext k
      exact ih k
    · simp only [extractedPrefix, Function.update_of_ne same]
      exact ih n

theorem source_substitute_map (f : R →+* S) (precision ell n : Nat) :
    f (sourceSubstitute (R := R) precision ell n) =
      sourceSubstitute (R := S) precision ell n := by
  by_cases divisible : n % ell = 0 <;> simp [sourceSubstitute, divisible]

theorem source_quotient_map (f : R →+* S) (precision ell n : Nat) :
    f (sourceQuotientCell (R := R) precision ell n) =
      sourceQuotientCell (R := S) precision ell n := by
  unfold sourceQuotientCell
  rw [convolution_map]
  have left : (fun k => f (finitePrefix
      (fun j => (SEAEtaSourceLoop.whileCell precision j : R)) precision k)) =
      finitePrefix (fun j => (SEAEtaSourceLoop.whileCell precision j : S)) precision := by
    funext k
    rw [finite_prefix_map]
    simp
  have right : (fun k => f (finitePrefix
      (inverseUnitCoefficient (finitePrefix (sourceSubstitute (R := R) precision ell) precision))
        precision k)) =
      finitePrefix
        (inverseUnitCoefficient (finitePrefix (sourceSubstitute (R := S) precision ell) precision))
          precision := by
    funext k
    rw [finite_prefix_map]
    congr 1
    funext j
    rw [inverse_unit_map]
    congr 1
    funext t
    rw [finite_prefix_map]
    congr 1
    funext u
    exact source_substitute_map f precision ell u
  rw [left, right]

theorem source_unit_map (f : R →+* S) (precision ell s n : Nat) :
    f (sourceUnitCell (R := R) precision ell s n) =
      sourceUnitCell (R := S) precision ell s n := by
  unfold sourceUnitCell
  rw [finite_power_map]
  congr 1
  funext k
  exact source_quotient_map f precision ell k

theorem eta_coefficient_map (f : R →+* S) (n : Nat) :
    f (etaCoefficients (R := R) n) = etaCoefficients (R := S) n := by
  have sourceR := SEAEtaSourceLoop.while_cell_cast (R := R) (n + 1) n (by omega) (by omega)
  have sourceS := SEAEtaSourceLoop.while_cell_cast (R := S) (n + 1) n (by omega) (by omega)
  change (SEAEtaSourceLoop.whileCell (n + 1) n : R) = etaCoefficients (R := R) n at sourceR
  change (SEAEtaSourceLoop.whileCell (n + 1) n : S) = etaCoefficients (R := S) n at sourceS
  rw [← sourceR, ← sourceS]
  simp

theorem e4_coefficient_map (f : R →+* S) (n : Nat) :
    f (e4Coefficient (R := R) n) = e4Coefficient (R := S) n := by
  by_cases zero : n = 0
  · simp [e4Coefficient, zero]
  · simp only [e4Coefficient, zero, ite_false, map_sum]
    apply Finset.sum_congr rfl
    intro d _
    by_cases member : 0 < d ∧ d ∣ n
    · have constant : f (240 : R) = (240 : S) := map_natCast f 240
      simp [member, constant]
    · simp [member]

theorem j_unit_map (f : R →+* S) (n : Nat) :
    f (jUnitCoefficient (R := R) n) = jUnitCoefficient (R := S) n := by
  have e4Map : (fun k => f (e4Coefficient (R := R) k)) = e4Coefficient (R := S) :=
    funext (e4_coefficient_map f)
  have etaMap : (fun k => f (etaCoefficients (R := R) k)) = etaCoefficients (R := S) :=
    funext (eta_coefficient_map f)
  unfold jUnitCoefficient
  rw [convolution_map]
  have left : (fun k => f (powerStream (e4Coefficient (R := R)) 3 k)) =
      powerStream (e4Coefficient (R := S)) 3 := by
    funext k
    rw [power_stream_map, e4Map]
  have right : (fun k => f (inverseUnitCoefficient
      (powerStream (etaCoefficients (R := R)) 24) k)) =
      inverseUnitCoefficient (powerStream (etaCoefficients (R := S)) 24) := by
    funext k
    rw [inverse_unit_map]
    congr 1
    funext j
    rw [power_stream_map, etaMap]
  rw [left, right]

theorem finite_target_map (f : R →+* S) (ell s v i precision n : Nat) :
    f (finiteTargetCell (R := R) ell s v i precision n) =
      finiteTargetCell (R := S) ell s v i precision n := by
  have unitMap : (fun k => f (sourceUnitCell (R := R) (ell * precision) ell s k)) =
      sourceUnitCell (R := S) (ell * precision) ell s := funext (source_unit_map f _ ell s)
  have reciprocalMap : (fun k => f (inverseUnitCoefficient
      (finitePrefix (sourceUnitCell (R := R) (ell * precision) ell s) precision) k)) =
      inverseUnitCoefficient
        (finitePrefix (sourceUnitCell (R := S) (ell * precision) ell s) precision) := by
    funext k
    rw [inverse_unit_map]
    congr 1
    funext j
    rw [finite_prefix_map, unitMap]
  unfold finiteTargetCell
  by_cases guard : i * v + i * v / ell ≤ n
  · simp only [guard, ite_true, map_add, map_mul, map_natCast, map_pow]
    rw [finite_power_map, finite_power_map, unitMap, reciprocalMap]
  · simp only [guard, ite_false, add_zero, map_mul, map_natCast]
    rw [finite_power_map, unitMap]

end Cryptopals.SEAEtaCoefficientNaturality59
