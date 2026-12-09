import TwoPrimePowerRoundtrip

set_option autoImplicit false

namespace Cryptopals.PaddingPublicCandidateReadout47

open ModularArithmetic TwoPrimePowerRoundtrip

def matchingCandidates (modulus exponent ciphertext : Nat)
    (candidates : Finset (Fin modulus)) : Finset (Fin modulus) :=
  candidates.filter (fun value =>
    powMod value.val exponent modulus = ciphertext)

/-- Re-encryption is injective on every canonical residue, including
    nonunits, when the two-prime RSA exponents satisfy the round-trip law. -/
theorem public_power_injective (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (left right : Fin (p * q))
    (same : powMod left.val exponent (p * q) =
      powMod right.val exponent (p * q)) : left = right := by
  have roundtrip := (roundtrip_iff p q exponent inverseExponent hp hq
    different exponentPositive inversePositive).mpr key
  have recovered := congrArg
    (fun ciphertext => powMod ciphertext inverseExponent (p * q)) same
  rw [roundtrip left.val left.isLt, roundtrip right.val right.isLt] at recovered
  exact Fin.ext recovered

theorem matching_candidates_singleton (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (actual : Fin (p * q)) (candidates : Finset (Fin (p * q)))
    (retained : actual ∈ candidates) :
    matchingCandidates (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates = {actual} := by
  classical
  ext rival
  constructor
  · intro member
    have same := (Finset.mem_filter.mp member).2
    exact Finset.mem_singleton.mpr
      (public_power_injective p q exponent inverseExponent hp hq different
        exponentPositive inversePositive key rival actual same)
  · intro member
    have equal := Finset.mem_singleton.mp member
    subst rival
    exact Finset.mem_filter.mpr ⟨retained, rfl⟩

def publicReadoutList (modulus exponent ciphertext : Nat)
    (candidates : List (Fin modulus)) : Option (Fin modulus) :=
  candidates.find? (fun value =>
    powMod value.val exponent modulus = ciphertext)

def checkedReadout (modulus exponent ciphertext : Nat) :
    List (Fin modulus) → Option (Fin modulus) × Nat
  | [] => (none, 0)
  | value :: rest =>
      if powMod value.val exponent modulus = ciphertext then
        (some value, 1)
      else
        let later := checkedReadout modulus exponent ciphertext rest
        (later.1, later.2 + 1)

theorem checked_readout_answer (modulus exponent ciphertext : Nat)
    (candidates : List (Fin modulus)) :
    (checkedReadout modulus exponent ciphertext candidates).1 =
      publicReadoutList modulus exponent ciphertext candidates := by
  induction candidates with
  | nil => rfl
  | cons value rest ih =>
      by_cases same : powMod value.val exponent modulus = ciphertext
      · simp [checkedReadout, publicReadoutList, same]
      · simp [checkedReadout, publicReadoutList, same, ih]

theorem checked_readout_cost (modulus exponent ciphertext : Nat)
    (candidates : List (Fin modulus)) :
    (checkedReadout modulus exponent ciphertext candidates).2 ≤
      candidates.length := by
  induction candidates with
  | nil => simp [checkedReadout]
  | cons value rest ih =>
      by_cases same : powMod value.val exponent modulus = ciphertext
      · simp [checkedReadout, same]
      · simp only [checkedReadout, same, ↓reduceIte,
          List.length_cons]
        omega

theorem public_readout_list_correct (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (actual : Fin (p * q)) (candidates : List (Fin (p * q)))
    (retained : actual ∈ candidates) :
    publicReadoutList (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates = some actual := by
  induction candidates with
  | nil => cases retained
  | cons head tail ih =>
      by_cases same : powMod head.val exponent (p * q) =
          powMod actual.val exponent (p * q)
      · have equal := public_power_injective p q exponent inverseExponent
          hp hq different exponentPositive inversePositive key head actual same
        subst head
        simp [publicReadoutList]
      · have inTail : actual ∈ tail := by
          have member := List.mem_cons.mp retained
          rcases member with headEqual | inTail
          · subst head
            exact False.elim (same rfl)
          · exact inTail
        simpa [publicReadoutList, same] using ih inTail

theorem public_readout_list_exact (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (actual : Fin (p * q)) (candidates : List (Fin (p * q))) :
    publicReadoutList (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates =
        if actual ∈ candidates then some actual else none := by
  induction candidates with
  | nil => simp [publicReadoutList]
  | cons head tail ih =>
      by_cases same : powMod head.val exponent (p * q) =
          powMod actual.val exponent (p * q)
      · have equal := public_power_injective p q exponent inverseExponent
          hp hq different exponentPositive inversePositive key head actual same
        subst head
        simp [publicReadoutList]
      · have differentHead : head ≠ actual := by
          intro equal
          subst head
          exact same rfl
        have actualNe : actual ≠ head := Ne.symm differentHead
        simpa [publicReadoutList, same, actualNe] using ih

theorem checked_readout_failure_iff_absent
    (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (actual : Fin (p * q)) (candidates : List (Fin (p * q))) :
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates).1 ≠ some actual ↔
        actual ∉ candidates := by
  rw [checked_readout_answer,
    public_readout_list_exact p q exponent inverseExponent hp hq different
      exponentPositive inversePositive key actual candidates]
  by_cases retained : actual ∈ candidates <;> simp [retained]

theorem checked_readout_correct (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (actual : Fin (p * q)) (candidates : List (Fin (p * q)))
    (retained : actual ∈ candidates) :
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates).1 = some actual ∧
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates).2 ≤
        candidates.length := by
  exact ⟨(checked_readout_answer _ _ _ _).trans
      (public_readout_list_correct p q exponent inverseExponent hp hq
        different exponentPositive inversePositive key actual candidates retained),
    checked_readout_cost _ _ _ _⟩

theorem three_candidate_readout (p q exponent inverseExponent : Nat)
    (hp : p.Prime) (hq : q.Prime) (different : p ≠ q)
    (exponentPositive : 0 < exponent)
    (inversePositive : 0 < inverseExponent)
    (key : exponent * inverseExponent ≡ 1 [MOD (p - 1).lcm (q - 1)])
    (actual : Fin (p * q)) (candidates : List (Fin (p * q)))
    (retained : actual ∈ candidates) (small : candidates.length ≤ 3) :
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates).1 = some actual ∧
    (checkedReadout (p * q) exponent
      (powMod actual.val exponent (p * q)) candidates).2 ≤ 3 := by
  have checked := checked_readout_correct p q exponent inverseExponent hp hq
    different exponentPositive inversePositive key actual candidates retained
  exact ⟨checked.1, by omega⟩

theorem matching_count_le_candidates (modulus exponent ciphertext : Nat)
    (candidates : Finset (Fin modulus)) :
    (matchingCandidates modulus exponent ciphertext candidates).card ≤
      candidates.card := by
  classical
  exact Finset.card_filter_le _ _

end Cryptopals.PaddingPublicCandidateReadout47
