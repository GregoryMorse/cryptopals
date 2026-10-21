import SEAAtkinOrder
import SEAAtkinProjective

import Mathlib.Tactic

set_option autoImplicit false

/-! The exact trace set selected by the manual Atkin companion scan. A
Frobenius matrix with nonsquare characteristic discriminant and certified
projective order must have its true trace in this set. The separate
modular-fiber bridge must still identify that order with the eta fiber's
checked equal factor degree. -/
namespace Cryptopals.SEAAtkinCandidateScan

open Matrix SEAAtkinCompanion SEAAtkinOrder

/-- The finite prime-divisor loop implemented by both Atkin hosts, expressed
with the canonical set of distinct prime divisors of `order`. -/
def FinitePrimeDivisorTest {F : Type*} [CommRing F]
    (A : Matrix (Fin 2) (Fin 2) F) (order : Nat) : Prop :=
  (∃ scalar : F, scalar ≠ 0 ∧ A ^ order = scalar • 1) ∧
    ∀ q ∈ order.primeFactors,
      ¬ ∃ scalar : F, scalar ≠ 0 ∧ A ^ (order / q) = scalar • 1

theorem finite_prime_divisor_test_iff {F : Type*} [CommRing F]
    (A : Matrix (Fin 2) (Fin 2) F) (order : Nat)
    (positive : 0 < order) :
    FinitePrimeDivisorTest A order ↔ PrimeDivisorTest A order := by
  constructor
  · rintro ⟨power, checked⟩
    refine ⟨power, ?_⟩
    intro q prime divides
    exact checked q (Nat.mem_primeFactors.mpr
      ⟨prime, divides, by omega⟩)
  · rintro ⟨power, checked⟩
    refine ⟨power, ?_⟩
    intro q member
    obtain ⟨prime, divides, _⟩ := Nat.mem_primeFactors.mp member
    exact checked q prime divides

noncomputable def candidates (ell : Nat) [Fact (Nat.Prime ell)]
    (determinant : ZMod ell) (order : Nat) : Finset (ZMod ell) := by
  classical
  exact Finset.univ.filter fun trace =>
    ¬ IsSquare (trace ^ 2 - 4 * determinant) ∧
      PrimeDivisorTest (companion trace determinant) order

theorem mem_candidates_iff (ell : Nat) [Fact (Nat.Prime ell)]
    (determinant trace : ZMod ell) (order : Nat) :
    trace ∈ candidates ell determinant order ↔
      ¬ IsSquare (trace ^ 2 - 4 * determinant) ∧
        PrimeDivisorTest (companion trace determinant) order := by
  classical
  simp [candidates]

theorem mem_candidates_iff_finite (ell : Nat) [Fact (Nat.Prime ell)]
    (determinant trace : ZMod ell) (order : Nat) (positive : 0 < order) :
    trace ∈ candidates ell determinant order ↔
      ¬ IsSquare (trace ^ 2 - 4 * determinant) ∧
        FinitePrimeDivisorTest (companion trace determinant) order := by
  rw [mem_candidates_iff]
  exact and_congr_right fun _ =>
    (finite_prime_divisor_test_iff _ _ positive).symm

theorem actual_trace_is_candidate (ell : Nat) [Fact (Nat.Prime ell)]
    (a b c d : ZMod ell) (order : Nat)
    (nonsquare : ¬ IsSquare ((a + d) ^ 2 - 4 * (a * d - b * c)))
    (determinantNonzero : a * d - b * c ≠ 0)
    (projectiveOrder : HasProjectiveOrder (matrix a b c d) order) :
    a + d ∈ candidates ell (a * d - b * c) order := by
  rw [mem_candidates_iff]
  exact ⟨nonsquare,
    companion_test_complete a b c d order projectiveOrder.1
      nonsquare determinantNonzero projectiveOrder⟩

/-- The eta-fiber transfer need only produce one nonzero torsion line with
the certified exact Frobenius orbit length. The matrix and companion proofs
then retain the actual trace in the host candidate set. -/
theorem actual_trace_of_line_orbit_is_candidate
    (ell : Nat) [Fact (Nat.Prime ell)]
    (a b c d x y : ZMod ell) (order : Nat) (positive : 0 < order)
    (nonsquare : ¬ IsSquare ((a+d)^2-4*(a*d-b*c)))
    (determinantNonzero : a*d-b*c ≠ 0)
    (nonzero : x ≠ 0 ∨ y ≠ 0)
    (period : ∃ scalar : ZMod ell, scalar ≠ 0 ∧
      (matrix a b c d)^order *ᵥ ![x,y] = scalar • ![x,y])
    (minimal : ∀ k : Nat, 0 < k → k < order →
      ¬ ∃ scalar : ZMod ell, scalar ≠ 0 ∧
        (matrix a b c d)^k *ᵥ ![x,y] = scalar • ![x,y]) :
    a+d ∈ candidates ell (a*d-b*c) order := by
  apply actual_trace_is_candidate ell a b c d order
    nonsquare determinantNonzero
  exact (SEAAtkinProjective.one_line_period_iff_projective_order
    a b c d x y order positive nonsquare nonzero).mpr ⟨period, minimal⟩

theorem candidate_has_projective_order (ell : Nat)
    [Fact (Nat.Prime ell)] (trace determinant : ZMod ell)
    (order : Nat) (positive : 0 < order)
    (determinantNonzero : determinant ≠ 0)
    (accepted : trace ∈ candidates ell determinant order) :
    HasProjectiveOrder (companion trace determinant) order := by
  let A := companion trace determinant
  have nonzero : A.det ≠ 0 := by
    simpa [A, companion, Matrix.det_fin_two] using determinantNonzero
  let g := GeneralLinearGroup.mkOfDetNeZero A nonzero
  have tested : PrimeDivisorTest (g : Matrix (Fin 2) (Fin 2) (ZMod ell)) order := by
    simpa [g, A] using
      (mem_candidates_iff ell determinant trace order).mp accepted |>.2
  have certified := (prime_divisor_test_exact g order positive).mp tested
  simpa [g, A] using certified

end Cryptopals.SEAAtkinCandidateScan
