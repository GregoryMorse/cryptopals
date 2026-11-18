import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Algebra.Polynomial.Splits

set_option autoImplicit false
set_option Elab.async false

/-! Common roots of a finite list of polynomials over a finite field.
Their number is the degree of one monic, split, square-free divisor. -/
namespace Cryptopals.FinitePolynomialCommonRoots

open Polynomial

noncomputable def fieldPolynomial (F : Type*) [Field F] [Fintype F] : F[X] :=
  X ^ Fintype.card F - X

variable {F : Type*} [Field F] [Fintype F]

private theorem field_polynomial_ne_zero : fieldPolynomial F ≠ 0 :=
  FiniteField.X_pow_card_sub_X_ne_zero F Fintype.one_lt_card

private theorem field_polynomial_root (point : F) : (fieldPolynomial F).IsRoot point := by
  rw [fieldPolynomial, IsRoot.def, eval_sub, eval_pow, eval_X, FiniteField.pow_card, sub_self]

private theorem field_polynomial_splits : (fieldPolynomial F).Splits := by
  apply Polynomial.splits_iff_card_roots.mpr
  rw [fieldPolynomial, FiniteField.roots_X_pow_card_sub_X,
    FiniteField.X_pow_card_sub_X_natDegree_eq F Fintype.one_lt_card]
  exact Finset.card_univ

variable [DecidableEq F]

private noncomputable def gcdWith (seed : F[X]) : List F[X] → F[X]
  | [] => seed
  | polynomial :: rest => EuclideanDomain.gcd polynomial (gcdWith seed rest)

omit [Fintype F] in
private theorem dvd_gcd_with (seed divisor : F[X]) (system : List F[X]) :
    divisor ∣ gcdWith seed system ↔ divisor ∣ seed ∧ ∀ polynomial ∈ system, divisor ∣ polynomial := by
  induction system with
  | nil => simp [gcdWith]
  | cons polynomial rest ih =>
    rw [gcdWith]
    constructor
    · intro divides
      obtain ⟨seedDvd, restDvd⟩ := ih.mp (divides.trans (EuclideanDomain.gcd_dvd_right _ _))
      refine ⟨seedDvd, fun entry member => ?_⟩
      rcases List.mem_cons.mp member with rfl | member
      · exact divides.trans (EuclideanDomain.gcd_dvd_left _ _)
      · exact restDvd entry member
    · rintro ⟨seedDvd, allDvd⟩
      exact EuclideanDomain.dvd_gcd (allDvd polynomial List.mem_cons_self)
        (ih.mpr ⟨seedDvd, fun entry member => allDvd entry (List.mem_cons_of_mem _ member)⟩)

noncomputable def commonDivisor (system : List F[X]) : F[X] :=
  normalize (gcdWith (fieldPolynomial F) system)

theorem common_divisor_spec (system : List F[X]) (divisor : F[X]) :
    divisor ∣ commonDivisor system ↔
      divisor ∣ fieldPolynomial F ∧ ∀ polynomial ∈ system, divisor ∣ polynomial := by
  rw [commonDivisor, dvd_normalize_iff, dvd_gcd_with]

private theorem common_divisor_dvd_field (system : List F[X]) :
    commonDivisor system ∣ fieldPolynomial F :=
  ((common_divisor_spec system _).mp (dvd_refl _)).1

theorem common_divisor_ne_zero (system : List F[X]) : commonDivisor system ≠ 0 := by
  intro zero
  have divides := common_divisor_dvd_field system
  rw [zero, zero_dvd_iff] at divides
  exact field_polynomial_ne_zero divides

theorem common_divisor_monic (system : List F[X]) : (commonDivisor system).Monic := by
  apply Polynomial.monic_normalize
  intro zero
  exact common_divisor_ne_zero system (by simp [commonDivisor, zero])

theorem common_divisor_split_nodup (system : List F[X]) :
    (commonDivisor system).Splits ∧ (commonDivisor system).roots.Nodup := by
  have divides := common_divisor_dvd_field system
  have smaller := Polynomial.roots.le_of_dvd field_polynomial_ne_zero divides
  rw [fieldPolynomial, FiniteField.roots_X_pow_card_sub_X] at smaller
  exact ⟨field_polynomial_splits.of_dvd field_polynomial_ne_zero divides,
    Multiset.nodup_of_le smaller Finset.univ.nodup⟩

noncomputable def commonRoots (system : List F[X]) : Finset F :=
  (commonDivisor system).roots.toFinset

theorem mem_common_roots (system : List F[X]) (point : F) :
    point ∈ commonRoots system ↔ ∀ polynomial ∈ system, polynomial.IsRoot point := by
  rw [commonRoots, Multiset.mem_toFinset, Polynomial.mem_roots (common_divisor_ne_zero system),
    ← Polynomial.dvd_iff_isRoot, common_divisor_spec]
  simp only [Polynomial.dvd_iff_isRoot, field_polynomial_root, true_and]

theorem card_common_roots (system : List F[X]) :
    (commonRoots system).card = (commonDivisor system).natDegree := by
  obtain ⟨splits, distinct⟩ := common_divisor_split_nodup system
  rw [commonRoots, Multiset.toFinset_card_of_nodup distinct, splits.natDegree_eq_card_roots]

theorem card_common_roots_le (system : List F[X]) {polynomial : F[X]}
    (member : polynomial ∈ system) (nonzero : polynomial ≠ 0) :
    (commonRoots system).card ≤ polynomial.natDegree := by
  rw [card_common_roots]
  exact Polynomial.natDegree_le_of_dvd
    (((common_divisor_spec system _).mp (dvd_refl _)).2 polynomial member) nonzero

theorem common_roots_empty_iff (system : List F[X]) :
    commonRoots system = ∅ ↔ (commonDivisor system).natDegree = 0 := by
  rw [← Finset.card_eq_zero, card_common_roots]

theorem common_root_unique_iff (system : List F[X]) :
    (∃! point, ∀ polynomial ∈ system, polynomial.IsRoot point) ↔
      (commonDivisor system).natDegree = 1 := by
  simp_rw [← mem_common_roots system, ← Finset.card_eq_one_iff_existsUnique, card_common_roots]

theorem common_roots_multiple_iff (system : List F[X]) :
    (∃ first second : F, (∀ polynomial ∈ system, polynomial.IsRoot first) ∧
      (∀ polynomial ∈ system, polynomial.IsRoot second) ∧ first ≠ second) ↔
        1 < (commonDivisor system).natDegree := by
  simp_rw [← mem_common_roots system, ← Finset.one_lt_card_iff, card_common_roots]

theorem common_roots_all_zero (system : List F[X]) (allZero : ∀ p ∈ system, p = 0) :
    commonRoots system = Finset.univ := by
  rw [Finset.eq_univ_iff_forall]
  intro point
  apply (mem_common_roots system point).mpr
  intro polynomial member
  simp [allZero polynomial member, IsRoot.def]

/-- `none` is the unconstrained root set. `some ∅` is an impossible constraint. -/
def intersectReadouts (readout : F[X] → Option (Finset F)) (system : List F[X]) : Finset F :=
  system.foldr (fun polynomial remaining => (readout polynomial).getD Finset.univ ∩ remaining) Finset.univ

theorem intersect_readouts_eq (readout : F[X] → Option (Finset F)) (system : List F[X])
    (correct : ∀ polynomial ∈ system, ∀ point : F,
      point ∈ (readout polynomial).getD Finset.univ ↔ polynomial.IsRoot point) :
    intersectReadouts readout system = commonRoots system := by
  ext point
  rw [mem_common_roots]
  induction system with
  | nil => simp [intersectReadouts]
  | cons polynomial rest ih =>
    rw [intersectReadouts, List.foldr_cons, Finset.mem_inter, correct _ List.mem_cons_self point]
    change polynomial.IsRoot point ∧ point ∈ intersectReadouts readout rest ↔ _
    rw [ih (fun p mem => correct p (List.mem_cons_of_mem _ mem))]
    simp only [List.forall_mem_cons]

def rootSupport (report : Option (List (F × Nat))) : Option (Finset F) :=
  report.map fun entries => (entries.map Prod.fst).toFinset

omit [Field F] [Fintype F] in
private theorem mem_projected_roots (entries : List (F × Nat)) (point : F) :
    point ∈ (entries.map Prod.fst).toFinset ↔ ∃ multiplicity, (point, multiplicity) ∈ entries := by
  rw [List.mem_toFinset, List.mem_map]
  constructor
  · rintro ⟨⟨root, multiplicity⟩, member, rfl⟩
    exact ⟨multiplicity, member⟩
  · rintro ⟨multiplicity, member⟩
    exact ⟨(point, multiplicity), member, rfl⟩

theorem intersect_reports_eq (report : F[X] → Option (List (F × Nat))) (system : List F[X])
    (noRestriction : ∀ p ∈ system, report p = none → p = 0)
    (complete : ∀ p ∈ system, ∀ entries, report p = some entries → ∀ point : F,
      p.IsRoot point ↔ ∃ multiplicity, (point, multiplicity) ∈ entries) :
    intersectReadouts (rootSupport ∘ report) system = commonRoots system := by
  apply intersect_readouts_eq
  intro polynomial member point
  cases reported : report polynomial with
  | none =>
    simp only [Function.comp_apply, reported, rootSupport, Option.map_none, Option.getD_none,
      Finset.mem_univ, true_iff]
    simp [noRestriction polynomial member reported, IsRoot.def]
  | some entries =>
    simp only [Function.comp_apply, rootSupport, reported, Option.map_some, Option.getD_some]
    exact (mem_projected_roots entries point).trans (complete polynomial member entries reported point).symm

end Cryptopals.FinitePolynomialCommonRoots
