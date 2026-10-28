import SEAEtaExtractionRowWork
import SEAEtaExtractionSemantics

set_option autoImplicit false

/-! Complete finite-row correctness.  A retained polynomial representation
implies acceptance and exact recovery.  Conversely, acceptance constructs
such a representation.  These are finite-series statements, not a claim
that a finite check alone proves global modularity. -/
namespace Cryptopals.SEAEtaExtractionRowCorrectness

open SEASeriesReductionWork SEASeriesStreams SEAEtaExtractionSemantics
open SEAEtaJExtraction SEAEtaJTriangular

variable {R : Type*} [CommRing R]

theorem polynomial_solution (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (unit : Nat→R) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat)
    (enough : weight < precision) (agrees : BasisAgrees f unit basis precision weight)
    (head : unit 0=1) (coefficients : Nat→R)
    (future : ∀ n,weight < n → coefficients n=0)
    (representation : ∀ n < precision,normalizedPolynomialCell unit coefficients weight n=f (input.getD n 0)) :
    (fun n => f ((SEAEtaExtractionRowWork.core context input basis precision weight).coeff n))=coefficients ∧
      ∀ n < precision,f ((SEAEtaExtractionRowWork.core context input basis precision weight).residual n)=0 := by
  have recovered : extractedPrefix unit (fun n => f (input.getD n 0)) weight (weight+1)=coefficients := by
    funext n
    by_cases inside : n ≤ weight
    · exact extracted_matches_polynomial unit _ coefficients weight head
        (fun k within => representation k (by omega)) n inside
    · rw [extracted_future_zero unit _ weight (weight+1) n (by omega),future n (by omega)]
  have refined := prefix_refinement f context preserves unit (fun n => input.getD n 0) basis
    precision weight (weight+1) enough (le_refl _) agrees
  dsimp only [SEAEtaExtractionRowWork.core]
  refine ⟨refined.1.trans recovered,?_⟩
  intro n inside
  rw [refined.2 n inside,recovered,representation n inside,sub_self]

theorem recovered_coefficients (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (unit : Nat→R) (input : List Int) (basis : Nat→Nat→Int) (precision weight degree : Nat)
    (enough : weight < precision) (agrees : BasisAgrees f unit basis precision weight)
    (head : unit 0=1) (coefficients : Nat→R)
    (future : ∀ n,weight < n → coefficients n=0)
    (representation : ∀ n < precision,normalizedPolynomialCell unit coefficients weight n=f (input.getD n 0))
    (inside : degree ≤ weight) :
    f ((SEAEtaExtractionRowWork.compute context input basis precision weight).candidate.getD degree 0)=
      coefficients (weight-degree) := by
  change f ((SEAEtaExtractionLoop.values (SEAEtaExtractionRowWork.core context input basis precision weight) weight).getD degree 0)=_
  rw [SEAEtaExtractionLoop.row_coefficient _ weight degree inside]
  exact congrFun (polynomial_solution f context preserves unit input basis precision weight enough agrees head
    coefficients future representation).1 (weight-degree)

theorem finite_certificate (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (unit : Nat→R) (input : List Int) (basis : Nat→Nat→Int) (precision weight : Nat)
    (enough : weight < precision) (agrees : BasisAgrees f unit basis precision weight)
    (accepted : (SEAEtaExtractionRowWork.compute context input basis precision weight).failure=none) :
    (∀ n,weight < n → f ((SEAEtaExtractionRowWork.core context input basis precision weight).coeff n)=0) ∧
      ∀ n < precision,normalizedPolynomialCell unit
        (fun k => f ((SEAEtaExtractionRowWork.core context input basis precision weight).coeff k)) weight n=f (input.getD n 0) := by
  dsimp only [SEAEtaExtractionRowWork.core]
  have refined := prefix_refinement f context preserves unit (fun n => input.getD n 0) basis
    precision weight (weight+1) enough (le_refl _) agrees
  have zero := (SEAEtaExtractionRowWork.accepted_iff context input basis precision weight).mp accepted
  dsimp only [SEAEtaExtractionRowWork.core] at zero
  constructor
  · intro n after
    rw [SEAEtaExtractionLoop.future_zero context _ basis precision weight (weight+1) n (by omega),map_zero]
  · intro n inside
    rw [refined.1]
    have value := refined.2 n inside
    rw [zero n inside,map_zero] at value
    exact (sub_eq_zero.mp value.symm).symm

theorem accepted_integer (context : Context) (unit : Nat→Int) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight : Nat) (mode : context.modulus=none) (enough : weight < precision)
    (agrees : BasisAgrees (RingHom.id Int) unit basis precision weight) (head : unit 0=1)
    (coefficients : Nat→Int) (future : ∀ n,weight < n → coefficients n=0)
    (representation : ∀ n < precision,normalizedPolynomialCell unit coefficients weight n=input.getD n 0) :
    (SEAEtaExtractionRowWork.compute context input basis precision weight).failure=none := by
  have solved := polynomial_solution (RingHom.id Int) context (integer_normalization context mode)
    unit input basis precision weight enough agrees head coefficients future representation
  exact (SEAEtaExtractionRowWork.accepted_iff context input basis precision weight).mpr solved.2

theorem accepted_modular (context : Context) (p : Nat) (unit : Nat→ZMod p) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight : Nat) (mode : context.modulus=some p) (enough : weight < precision)
    (agrees : BasisAgrees (Int.castRingHom (ZMod p)) unit basis precision weight) (head : unit 0=1)
    (coefficients : Nat→ZMod p) (future : ∀ n,weight < n → coefficients n=0)
    (representation : ∀ n < precision,normalizedPolynomialCell unit coefficients weight n=(input.getD n 0 : ZMod p)) :
    (SEAEtaExtractionRowWork.compute context input basis precision weight).failure=none := by
  have solved := polynomial_solution (Int.castRingHom (ZMod p)) context (modular_normalization context p mode)
    unit input basis precision weight enough agrees head coefficients future representation
  apply (SEAEtaExtractionRowWork.accepted_iff context input basis precision weight).mpr
  intro n inside
  have zero : ((SEAEtaExtractionRowWork.core context input basis precision weight).residual n : ZMod p)=0 := solved.2 n inside
  have canonical := SEAEtaExtractionBounds.modular_residual_canonical context (fun k => input.getD k 0) basis
    precision weight (weight+1) p enough (by omega) (le_refl _) mode n inside
  have equal := (ZMod.intCast_eq_intCast_iff'
    ((SEAEtaExtractionRowWork.core context input basis precision weight).residual n) (0 : Int) p).mp
      (by simpa only [Int.cast_zero] using zero)
  dsimp only [SEAEtaExtractionRowWork.core] at equal
  rwa [Int.emod_eq_of_lt canonical.1 canonical.2,Int.zero_emod] at equal

theorem integer_acceptance_iff (context : Context) (unit : Nat→Int) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight : Nat) (mode : context.modulus=none) (enough : weight < precision)
    (agrees : BasisAgrees (RingHom.id Int) unit basis precision weight) (head : unit 0=1) :
    (SEAEtaExtractionRowWork.compute context input basis precision weight).failure=none ↔
      ∃ coefficients : Nat→Int,(∀ n,weight < n → coefficients n=0) ∧
        ∀ n < precision,normalizedPolynomialCell unit coefficients weight n=input.getD n 0 := by
  constructor
  · intro accepted
    exact ⟨_,finite_certificate (RingHom.id Int) context (integer_normalization context mode) unit input basis
      precision weight enough agrees accepted⟩
  · rintro ⟨coefficients,future,representation⟩
    exact accepted_integer context unit input basis precision weight mode enough agrees head coefficients future representation

theorem modular_acceptance_iff (context : Context) (p : Nat) (unit : Nat→ZMod p) (input : List Int) (basis : Nat→Nat→Int)
    (precision weight : Nat) (mode : context.modulus=some p) (enough : weight < precision)
    (agrees : BasisAgrees (Int.castRingHom (ZMod p)) unit basis precision weight) (head : unit 0=1) :
    (SEAEtaExtractionRowWork.compute context input basis precision weight).failure=none ↔
      ∃ coefficients : Nat→ZMod p,(∀ n,weight < n → coefficients n=0) ∧
        ∀ n < precision,normalizedPolynomialCell unit coefficients weight n=(input.getD n 0 : ZMod p) := by
  constructor
  · intro accepted
    exact ⟨_,finite_certificate (Int.castRingHom (ZMod p)) context (modular_normalization context p mode)
      unit input basis precision weight enough agrees accepted⟩
  · rintro ⟨coefficients,future,representation⟩
    exact accepted_modular context p unit input basis precision weight mode enough agrees head coefficients future representation

end Cryptopals.SEAEtaExtractionRowCorrectness
