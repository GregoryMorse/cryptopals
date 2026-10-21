import GF128WordRoot

set_option autoImplicit false

/-! A certificate boundary for the Python/C# Challenge 63 factorization.
The hosts reconstruct the input polynomial from their returned factors and
check that every factor is canonical, monic and irreducible with positive
multiplicity. The correctness of the factor-search loop is unnecessary once
those independently checkable conditions hold. -/
namespace Cryptopals.GF128HostCertificate63

open Polynomial
open GF128WordPolynomial

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def hostFactorProduct : List (List Word × Nat) → Polynomial Field
  | [] => 1
  | (factor, multiplicity) :: rest =>
      denote factor ^ multiplicity * hostFactorProduct rest

def ValidHostFactors (factors : List (List Word × Nat)) : Prop :=
  ∀ entry ∈ factors,
    (denote entry.1).Monic ∧
      Irreducible (denote entry.1) ∧
      0 < entry.2 ∧
      trimWords entry.1 = entry.1

/-! The first, cheap validator pass accounts for polynomial degree before
reconstruction. The host implementations compare multiplicity with the
remaining degree divided by the factor degree, so even an untrusted enormous
multiplicity cannot start an enormous multiplication loop. -/
def degreeWeight : List (List Word × Nat) → Nat
  | [] => 0
  | entry :: rest => entry.2 * (entry.1.length - 1) + degreeWeight rest

def reconstructionMultiplications : List (List Word × Nat) → Nat
  | [] => 0
  | entry :: rest => entry.2 + reconstructionMultiplications rest

def degreeBudget : Nat → List (List Word × Nat) → Bool
  | remaining, [] => remaining == 0
  | remaining, entry :: rest =>
      let degree := entry.1.length - 1
      decide (0 < entry.2) && decide (0 < degree) &&
        decide (entry.2 ≤ remaining / degree) &&
          degreeBudget (remaining - entry.2 * degree) rest

theorem degreeBudget_sound (remaining : Nat)
    (factors : List (List Word × Nat))
    (accepted : degreeBudget remaining factors = true) :
    degreeWeight factors = remaining ∧
      ∀ entry ∈ factors, 0 < entry.2 ∧ 1 < entry.1.length := by
  induction factors generalizing remaining with
  | nil =>
      simp [degreeBudget, degreeWeight] at accepted ⊢
      omega
  | cons entry rest ih =>
      simp only [degreeBudget, Bool.and_eq_true, decide_eq_true_eq] at accepted
      obtain ⟨⟨⟨positive, degreePositive⟩, within⟩, tail⟩ := accepted
      have used : entry.2 * (entry.1.length - 1) ≤ remaining := by
        exact (Nat.le_div_iff_mul_le degreePositive).mp within
      obtain ⟨tailWeight, tailValid⟩ := ih _ tail
      constructor
      · simp only [degreeWeight]
        omega
      · intro candidate member
        simp only [List.mem_cons] at member
        rcases member with same | later
        · subst candidate
          constructor
          · exact positive
          · omega
        · exact tailValid candidate later

theorem reconstructionMultiplications_le_degreeWeight
    (factors : List (List Word × Nat))
    (positiveDegrees : ∀ entry ∈ factors, 1 < entry.1.length) :
    reconstructionMultiplications factors ≤ degreeWeight factors := by
  induction factors with
  | nil => simp [reconstructionMultiplications, degreeWeight]
  | cons entry rest ih =>
      have headDegree : 1 < entry.1.length := positiveDegrees entry (by simp)
      have tailDegrees : ∀ candidate ∈ rest, 1 < candidate.1.length := by
        intro candidate member
        exact positiveDegrees candidate (by simp [member])
      have headBound : entry.2 ≤ entry.2 * (entry.1.length - 1) := by
        have oneLe : 1 ≤ entry.1.length - 1 := by omega
        simpa using Nat.mul_le_mul_left entry.2 oneLe
      have tailBound := ih tailDegrees
      simp only [reconstructionMultiplications, degreeWeight]
      omega

/-- The host's repeated-product loop executes at most one multiplication per
    degree of the input; a certificate cannot inflate it via multiplicity. -/
theorem degreeBudget_bounds_reconstruction (remaining : Nat)
    (factors : List (List Word × Nat))
    (accepted : degreeBudget remaining factors = true) :
    reconstructionMultiplications factors ≤ remaining := by
  obtain ⟨exactDegree, valid⟩ := degreeBudget_sound remaining factors accepted
  rw [← exactDegree]
  exact reconstructionMultiplications_le_degreeWeight factors
    (fun entry member => (valid entry member).2)

theorem host_product_root_has_factor (factors : List (List Word × Nat))
    (key : Field) (root : (hostFactorProduct factors).eval key = 0) :
    ∃ entry ∈ factors, (denote entry.1).eval key = 0 := by
  induction factors with
  | nil => simp [hostFactorProduct] at root
  | cons entry rest ih =>
      rcases entry with ⟨factor, multiplicity⟩
      change (denote factor ^ multiplicity * hostFactorProduct rest).eval key = 0
        at root
      rw [eval_mul, eval_pow] at root
      rcases mul_eq_zero.mp root with head | tail
      · have factorZero : (denote factor).eval key = 0 := by
          by_contra nonzero
          exact (pow_ne_zero _ nonzero) head
        exact ⟨(factor, multiplicity), by simp, factorZero⟩
      · obtain ⟨found, member, zero⟩ := ih tail
        exact ⟨found, by simp [member], zero⟩

/-- A checked host factor list cannot omit a field root from its extracted
    two-word linear candidates. This uses the actual source array shape. -/
theorem verified_host_factors_contain_root (coefficients : List Word)
    (leading key : Word) (factors : List (List Word × Nat))
    (reconstruct :
      C (GF128Rabin.wordToField leading) * hostFactorProduct factors =
        denote coefficients)
    (leadingNonzero : leading ≠ 0)
    (valid : ValidHostFactors factors)
    (keyRoot : (denote coefficients).eval (GF128Rabin.wordToField key) = 0) :
    ∃ entry ∈ factors, entry.1.length = 2 ∧ entry.1.headD 0 = key := by
  rw [← reconstruct, eval_mul, eval_C] at keyRoot
  have scalarNonzero : GF128Rabin.wordToField leading ≠ 0 := by
    intro equal
    exact leadingNonzero ((GF128Rabin.wordToField_eq_zero_iff leading).mp equal)
  have productRoot := (mul_eq_zero.mp keyRoot).resolve_left scalarNonzero
  obtain ⟨entry, member, root⟩ :=
    host_product_root_has_factor factors (GF128Rabin.wordToField key)
      productRoot
  obtain ⟨monic, irreducible, _, canonical⟩ := valid entry member
  have degreeOne := Polynomial.natDegree_eq_of_degree_eq_some
    (Polynomial.degree_eq_one_of_irreducible_of_root irreducible root)
  have extracted := GF128WordRoot.monic_linear_factor_extracts_key
    entry.1 key monic degreeOne root
  rw [canonical] at extracted
  exact ⟨entry, member, extracted.1, extracted.2⟩

/-- An authentic same-nonce transcript and a checked host factorization
    place the true GHASH key in the source's candidate list. -/
theorem authentic_key_in_verified_host_factors
    (left right : List Word) (leftTag rightTag mask key leading : Word)
    (factors : List (List Word × Nat))
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key right)
    (reconstruct :
      C (GF128Rabin.wordToField leading) * hostFactorProduct factors =
        denote (GCMNonceReuse.authenticationPolynomialWords
          left right (leftTag ^^^ rightTag)))
    (leadingNonzero : leading ≠ 0)
    (valid : ValidHostFactors factors) :
    ∃ entry ∈ factors, entry.1.length = 2 ∧ entry.1.headD 0 = key := by
  exact verified_host_factors_contain_root
    (GCMNonceReuse.authenticationPolynomialWords
      left right (leftTag ^^^ rightTag))
    leading key factors reconstruct leadingNonzero valid
    (GF128WordRoot.true_key_denote_root left right leftTag rightTag mask key
      sameLength leftAuthentic rightAuthentic)

end Cryptopals.GF128HostCertificate63
