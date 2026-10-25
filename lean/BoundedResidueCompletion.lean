import ExecutableBoundedLog
import BoundedSearchBudget

set_option autoImplicit false

/-! Exact inclusive quotient intervals and finite scalar fibers. The large
fiber is a mathematical specification, not an instruction to enumerate it;
the group completion below uses the proved square-root-size bounded search. -/
namespace Cryptopals.BoundedResidueCompletion

def upper (limit modulus residue : Nat) : Nat := (limit - 1 - residue) / modulus
def assemble (modulus residue quotient : Nat) : Nat := residue + quotient * modulus

theorem quotient_interval (limit modulus residue quotient : Nat) (positive : 0 < modulus)
    (residueWithin : residue < limit) :
    quotient ≤ upper limit modulus residue ↔ assemble modulus residue quotient < limit := by
  rw [upper, Nat.le_div_iff_mul_le positive]
  unfold assemble
  omega

theorem quotient_decomposition (value modulus : Nat) :
    assemble modulus (value % modulus) (value / modulus) = value := by
  simpa only [assemble, Nat.mul_comm] using Nat.mod_add_div value modulus

theorem assemble_residue (modulus residue quotient : Nat) (within : residue < modulus) :
    assemble modulus residue quotient % modulus = residue := by
  simp [assemble, Nat.add_mod, Nat.mod_eq_of_lt within]

theorem bounded_decomposition (limit modulus value : Nat) (positive : 0 < modulus) (within : value < limit) :
    value / modulus ≤ upper limit modulus (value % modulus) ∧
      assemble modulus (value % modulus) (value / modulus) = value := by
  have residueWithin := (Nat.mod_le value modulus).trans_lt within
  have equation := quotient_decomposition value modulus
  exact ⟨(quotient_interval limit modulus _ _ positive residueWithin).2 (by rw [equation]; exact within), equation⟩

theorem exact_quotient_fiber (limit modulus residue value : Nat) (positive : 0 < modulus)
    (residueWithin : residue < modulus) (modulusWithin : modulus ≤ limit) :
    (∃ quotient ≤ upper limit modulus residue, assemble modulus residue quotient = value) ↔
      value < limit ∧ value % modulus = residue := by
  constructor
  · rintro ⟨quotient, bounded, rfl⟩
    exact ⟨(quotient_interval limit modulus residue quotient positive
      (residueWithin.trans_le modulusWithin)).1 bounded, assemble_residue modulus residue quotient residueWithin⟩
  · rintro ⟨within, residueExact⟩
    obtain ⟨bounded, equation⟩ := bounded_decomposition limit modulus value positive within
    rw [residueExact] at bounded equation
    exact ⟨value / modulus, bounded, equation⟩

def candidates (limit modulus : Nat) (residues : List Nat) : Finset Nat :=
  residues.toFinset.biUnion fun residue =>
    (Finset.range (upper limit modulus residue + 1)).image (assemble modulus residue)

theorem candidates_exact (limit modulus : Nat) (residues : List Nat) (value : Nat)
    (positive : 0 < modulus) (modulusWithin : modulus ≤ limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) :
    value ∈ candidates limit modulus residues ↔ value < limit ∧ value % modulus ∈ residues := by
  simp only [candidates, Finset.mem_biUnion, List.mem_toFinset, Finset.mem_image, Finset.mem_range]
  constructor
  · rintro ⟨residue, member, quotient, within, equation⟩
    obtain ⟨bounded, residueEq⟩ := (exact_quotient_fiber limit modulus residue value positive
      (canonical residue member) modulusWithin).1 ⟨quotient, by omega, equation⟩
    exact ⟨bounded, residueEq ▸ member⟩
  · rintro ⟨bounded, member⟩
    obtain ⟨quotient, within, equation⟩ := (exact_quotient_fiber limit modulus (value % modulus) value
      positive (Nat.mod_lt value positive) modulusWithin).2 ⟨bounded, rfl⟩
    exact ⟨value % modulus, member, quotient, by omega, equation⟩

theorem zero_shortcut_bound (limit modulus residue : Nat) (modulusWithin : modulus ≤ limit)
    (canonical : residue < modulus) : residue < limit := canonical.trans_le modulusWithin

theorem one_shortcut_bound (limit modulus residue : Nat) (safeStride : 2 * modulus ≤ limit)
    (canonical : residue < modulus) : residue + modulus < limit := by omega

variable {G : Type*} [AddCommGroup G]

theorem assembled_group (base : G) (modulus residue quotient : Nat) :
    assemble modulus residue quotient • base = residue • base + quotient • (modulus • base) := by
  rw [assemble, add_nsmul, mul_nsmul]
  rw [smul_comm modulus quotient]

theorem target_quotient (base : G) (limit modulus value : Nat) (positive : 0 < modulus) (within : value < limit) :
    value / modulus ≤ upper limit modulus (value % modulus) ∧
      value • base - (value % modulus) • base = (value / modulus) • (modulus • base) := by
  obtain ⟨bounded, equation⟩ := bounded_decomposition limit modulus value positive within
  refine ⟨bounded, ?_⟩
  have groupEquation := congrArg (fun scalar => scalar • base) equation
  rw [assembled_group] at groupEquation
  rw [← groupEquation]
  abel

theorem assembled_target_iff (base point : G) (modulus residue quotient : Nat) :
    quotient • (modulus • base) = point - residue • base ↔
      assemble modulus residue quotient • base = point := by
  rw [assembled_group]
  constructor
  · intro equation
    rw [equation]
    abel
  · intro equation
    rw [← equation]
    abel

end Cryptopals.BoundedResidueCompletion
