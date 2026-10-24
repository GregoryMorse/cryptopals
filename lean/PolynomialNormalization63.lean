import PolynomialFactorPipeline63
import SquareFreeDegreeBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Public coefficient-list boundary: manual monic normalization, the exact
original leading word, zero rejection and constant output. Reconstruction
uses manual repeated schoolbook multiplication, including multiplicities. -/
namespace Cryptopals.PolynomialNormalization63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordEDF GF128WordSquareFree
open GF128WordFullFactorization PolynomialWordCanonical PolynomialFactorPipeline63

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField
abbrev Entry := SquareFreeSource63.Entry

def normalized (value : List Word) (nonempty : trimWords value ≠ []) : SquareFreeSource63.Input where
  value := monicWords value
  nonempty := trimWords_nonempty_of_denote_nonzero _ (monicWords_is_monic value nonempty).ne_zero
  canonical := monicWords_canonical value
  monic := monicWords_is_monic value nonempty

theorem normalized_degree (value : List Word) (nonempty : trimWords value ≠ []) :
    (denote (normalized value nonempty).value).natDegree = (denote value).natDegree := by
  obtain ⟨forward, backward⟩ := monicWords_associated value nonempty
  exact Nat.le_antisymm (Polynomial.natDegree_le_of_dvd backward (denote_nonzero_of_trim_nonempty value nonempty))
    (Polynomial.natDegree_le_of_dvd forward (normalized value nonempty).monic.ne_zero)

def asEntries (factors : List (EDFBucket × Nat)) : List Entry := factors.map fun entry => (entry.1.value, entry.2)

theorem as_entries_product (factors : List (EDFBucket × Nat)) : yunProduct (asEntries factors) = factorProduct factors := by
  induction factors with
  | nil => rfl
  | cons entry rest ih => simp only [asEntries, List.map_cons, yunProduct, factorProduct, ← ih]

def factors (value : List Word) (nonempty : trimWords value ≠ []) : List Entry := asEntries (monicRun (normalized value nonempty))

theorem factors_product (value : List Word) (nonempty : trimWords value ≠ []) :
    yunProduct (factors value nonempty) = denote (monicWords value) := by
  rw [factors, as_entries_product, monic_product]
  rfl

theorem factors_irreducible (value : List Word) (nonempty : trimWords value ≠ []) :
    ∀ entry ∈ factors value nonempty, Irreducible (denote entry.1) ∧ 0 < entry.2 := by
  intro entry member
  obtain ⟨source, sourceMember, same⟩ := List.mem_map.mp member
  subst entry
  exact monic_irreducible (normalized value nonempty) source sourceMember

theorem factors_good (value : List Word) (nonempty : trimWords value ≠ []) :
    ∀ entry ∈ factors value nonempty, SquareFreeSource63.Good entry := by
  intro entry member
  obtain ⟨source, sourceMember, same⟩ := List.mem_map.mp member
  subst entry
  have valid := monic_irreducible (normalized value nonempty) source sourceMember
  exact ⟨source.1.monic, source.1.canonical, source.1.squarefree, source.1.positiveDegree, valid.2⟩

theorem factors_pairwise (value : List Word) (nonempty : trimWords value ≠ []) :
    (factors value nonempty).Pairwise (fun left right => IsCoprime (denote left.1) (denote right.1)) :=
  List.pairwise_map.mpr (monic_pairwise (normalized value nonempty))

theorem factors_weight (value : List Word) (nonempty : trimWords value ≠ []) :
    SquareFreeDegreeBudget63.weight (factors value nonempty) = (denote value).natDegree := by
  rw [SquareFreeDegreeBudget63.weight_eq_product_degree _ (factors_good value nonempty), factors_product]
  exact normalized_degree value nonempty

theorem factors_length_bound (value : List Word) (nonempty : trimWords value ≠ []) :
    (factors value nonempty).length ≤ (denote value).natDegree := by
  rw [← factors_weight value nonempty]
  exact SquareFreeDegreeBudget63.length_le_weight _ (factors_good value nonempty)

theorem factors_constant (value : List Word) (nonempty : trimWords value ≠ []) (constant : (denote value).natDegree = 0) :
    factors value nonempty = [] := by
  have length := factors_length_bound value nonempty
  exact List.length_eq_zero_iff.mp (by omega)

structure Result where
  leading : Word
  entries : List Entry

@[irreducible] def factorNonzero (value : List Word) (nonempty : trimWords value ≠ []) : Result :=
  ⟨(trimWords value).getLast nonempty, factors value nonempty⟩

theorem leading_nonzero (value : List Word) (nonempty : trimWords value ≠ []) : (factorNonzero value nonempty).leading ≠ 0 := by
  rw [factorNonzero]
  exact canonical_getLast_nonzero _ (trimWords_idempotent value) nonempty

theorem scalar_reconstruction (value : List Word) (nonempty : trimWords value ≠ []) :
    C (GF128Rabin.wordToField (factorNonzero value nonempty).leading) * yunProduct (factorNonzero value nonempty).entries = denote value := by
  rw [factorNonzero, factors_product]
  exact leading_scalar_reconstruction value nonempty

def repeatMultiply (base : List Word) : Nat → List Word → List Word
  | 0, accumulator => accumulator
  | count + 1, accumulator => repeatMultiply base count (schoolbookMultiply accumulator base)

theorem repeat_multiply_denote (base : List Word) (count : Nat) (accumulator : List Word) :
    denote (repeatMultiply base count accumulator) = denote accumulator * denote base ^ count := by
  induction count generalizing accumulator with
  | zero => simp only [repeatMultiply, pow_zero, mul_one]
  | succ count ih => rw [repeatMultiply, ih, denote_schoolbookMultiply, pow_succ]; ring

def reconstructLoop : List Entry → List Word → List Word
  | [], accumulator => accumulator
  | entry :: rest, accumulator => reconstructLoop rest (repeatMultiply entry.1 entry.2 accumulator)

theorem reconstruct_loop_denote (entries : List Entry) (accumulator : List Word) :
    denote (reconstructLoop entries accumulator) = denote accumulator * yunProduct entries := by
  induction entries generalizing accumulator with
  | nil => simp only [reconstructLoop, yunProduct, mul_one]
  | cons entry rest ih => rw [reconstructLoop, ih, repeat_multiply_denote, yunProduct]; ring

@[irreducible] def reconstruct (result : Result) : List Word := trimWords (reconstructLoop result.entries [result.leading])

theorem reconstruct_denote (result : Result) :
    denote (reconstruct result) = C (GF128Rabin.wordToField result.leading) * yunProduct result.entries := by
  rw [reconstruct, denote_trimWords, reconstruct_loop_denote]
  simp only [denote, mul_zero, add_zero]

theorem reconstruct_canonical (result : Result) : trimWords (reconstruct result) = reconstruct result := by
  rw [reconstruct]
  exact trimWords_idempotent _

theorem reconstruct_exact (value : List Word) (nonempty : trimWords value ≠ []) :
    reconstruct (factorNonzero value nonempty) = trimWords value := by
  apply canonical_injective _ _ (reconstruct_canonical _) (trimWords_idempotent value)
  rw [reconstruct_denote, scalar_reconstruction, denote_trimWords]

theorem constant_shape (value : List Word) (nonempty : trimWords value ≠ []) (constant : (trimWords value).length = 1) :
    factorNonzero value nonempty = ⟨(trimWords value).getLast nonempty, []⟩ := by
  have length := canonical_length_eq_degree_add_one value nonempty
  rw [denote_trimWords] at length
  have zero : (denote value).natDegree = 0 := by omega
  rw [factorNonzero, factors_constant value nonempty zero]

def checked (value : List Word) : Option Result :=
  if nonempty : trimWords value ≠ [] then
    if (trimWords value).length = 1 then some ⟨(trimWords value).getLast nonempty, []⟩
    else some (factorNonzero value nonempty)
  else none

theorem checked_accepts (value : List Word) (nonempty : trimWords value ≠ []) : checked value = some (factorNonzero value nonempty) := by
  rw [checked]
  split
  · split
    · rename_i constant
      exact congrArg some (constant_shape value nonempty constant).symm
    · rfl
  · rename_i empty
    exact False.elim (empty nonempty)

theorem checked_rejects_iff (value : List Word) : checked value = none ↔ denote value = 0 := by
  by_cases nonempty : trimWords value ≠ []
  · rw [checked_accepts value nonempty, denote_zero_iff]
    simp only [Option.some_ne_none, false_iff]
    exact nonempty
  · have empty : trimWords value = [] := not_not.mp nonempty
    simp [checked, empty, denote_zero_iff]

theorem checked_sound (value : List Word) (result : Result) (accepted : checked value = some result) :
    denote value ≠ 0 ∧ result.leading ≠ 0 ∧ reconstruct result = trimWords value := by
  by_cases nonempty : trimWords value ≠ []
  · rw [checked_accepts value nonempty] at accepted
    have same := Option.some.inj accepted
    subst result
    exact ⟨denote_nonzero_of_trim_nonempty _ nonempty, leading_nonzero _ nonempty, reconstruct_exact _ nonempty⟩
  · have zero := (denote_zero_iff value).mpr (not_not.mp nonempty)
    rw [(checked_rejects_iff value).mpr zero] at accepted
    cases accepted

theorem checked_constant (value : List Word) (nonempty : trimWords value ≠ []) (constant : (denote value).natDegree = 0) :
    (factorNonzero value nonempty).entries = [] := by
  rw [factorNonzero]
  exact factors_constant value nonempty constant

end Cryptopals.PolynomialNormalization63
