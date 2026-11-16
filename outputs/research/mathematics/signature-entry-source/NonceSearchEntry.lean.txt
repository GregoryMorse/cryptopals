import Solution6_44
import RSAEntry
import FiniteSearch
import Mathlib.GroupTheory.OrderOfElement

set_option autoImplicit false

namespace Cryptopals.NonceSearchEntry
open ModularArithmetic DSAAlgebra SmallNonceDSA RepeatedNonceDSA

def signedInverse (value : Int) (q : Nat) : Int := RSA.inverse (value % (q : Int)).toNat q

theorem signed_inverse_correct (value : Int) (q : Nat) (large : 1 < q)
    (coprime : Nat.gcd (value % (q : Int)).toNat q = 1) :
    Congruent (value * signedInverse value q) 1 q := by
  have remainder : ((value % (q : Int)).toNat : Int) = value % (q : Int) :=
    Int.toNat_of_nonneg (Int.emod_nonneg _ (by omega))
  have inverse := RSA.inverse_correct (value % (q : Int)).toNat q large coprime
  unfold Congruent signedInverse
  rw [Int.emod_eq_of_lt (by omega : (0 : Int) ≤ 1) (by omega : (1 : Int) < q)]
  calc
    _ = (value % (q : Int) * RSA.inverse (value % (q : Int)).toNat q) % (q : Int) := by simp [Int.mul_emod]
    _ = 1 := by rw [← remainder]; exact inverse

def keyCandidate (hash s r q nonce : Nat) : Int :=
  recoverPrivate hash s nonce (RSA.inverse r q) q

theorem key_candidate_bounds (hash s r q nonce : Nat) (positive : 0 < q) :
    0 ≤ keyCandidate hash s r q nonce ∧ keyCandidate hash s r q nonce < q := by
  exact ⟨Int.emod_nonneg _ (by omega), Int.emod_lt_of_pos _ (by omega)⟩

theorem key_candidate_correct (hash s r q nonce : Nat) (privateKey : Int)
    (large : 1 < q) (range : 0 ≤ privateKey ∧ privateKey < q)
    (coprime : Nat.gcd r q = 1)
    (signed : Congruent ((s : Int) * nonce) ((hash : Int) + privateKey * r) q) :
    keyCandidate hash s r q nonce = privateKey := by
  have inverse := RSA.inverse_correct r q large coprime
  apply private_recovery_exact hash privateKey r s nonce (RSA.inverse r q) q range signed
  unfold Congruent
  simpa only [Int.emod_eq_of_lt (by omega : (0 : Int) ≤ 1) (by omega : (1 : Int) < q)] using inverse

def publicSeparated (p q generator : Nat) : Prop :=
  ∀ left < q, ∀ right < q, powMod generator left p = powMod generator right p → left = right

theorem separated_of_exact_order (p q generator : Nat) (order : orderOf (generator : ZMod p) = q) :
    publicSeparated p q generator := by
  intro left leftSmall right rightSmall same
  apply pow_injOn_Iio_orderOf (x := (generator : ZMod p))
  · simpa only [order, Set.mem_Iio] using leftSmall
  · simpa only [order, Set.mem_Iio] using rightSmall
  · have castSame := (ZMod.natCast_eq_natCast_iff (generator^left) (generator^right) p).mpr
        (by change (generator^left) % p = (generator^right) % p
            simpa only [powMod_eq] using same)
    simpa only [Nat.cast_pow] using castSame

def nonceCandidates (p q generator publicKey hash r s limit : Nat) : List (Nat × Int) :=
  ((List.range (limit + 1)).map (fun nonce => (nonce, keyCandidate hash s r q nonce))).filter
    (fun row => decide (0 < row.1 ∧ powMod generator row.1 p % q = r ∧
      powMod generator row.2.toNat p = publicKey))

theorem nonce_candidates_iff (p q generator publicKey hash r s limit nonce : Nat) (key : Int) :
    (nonce, key) ∈ nonceCandidates p q generator publicKey hash r s limit ↔
      nonce ≤ limit ∧ key = keyCandidate hash s r q nonce ∧ 0 < nonce ∧
        powMod generator nonce p % q = r ∧ powMod generator key.toNat p = publicKey := by
  simp only [nonceCandidates, List.mem_filter, decide_eq_true_eq, List.mem_map, List.mem_range, Prod.mk.injEq]
  constructor
  · rintro ⟨⟨found, small, equal, keyEqual⟩, positive, rEqual, publicEqual⟩
    subst found
    exact ⟨by omega, keyEqual.symm, positive, rEqual, publicEqual⟩
  · rintro ⟨small, keyEqual, positive, rEqual, publicEqual⟩
    exact ⟨⟨nonce, by omega, rfl, keyEqual.symm⟩, positive, rEqual, publicEqual⟩

theorem nonce_candidate_complete (p q generator publicKey hash r s limit nonce : Nat) (privateKey : Int)
    (large : 1 < q) (range : 0 ≤ privateKey ∧ privateKey < q)
    (coprime : Nat.gcd r q = 1) (positive : 0 < nonce) (small : nonce ≤ limit)
    (signed : Congruent ((s : Int) * nonce) ((hash : Int) + privateKey * r) q)
    (nonceR : powMod generator nonce p % q = r)
    (publicMatches : powMod generator privateKey.toNat p = publicKey) :
    (nonce, privateKey) ∈ nonceCandidates p q generator publicKey hash r s limit := by
  exact (nonce_candidates_iff p q generator publicKey hash r s limit nonce privateKey).mpr
    ⟨small, (key_candidate_correct hash s r q nonce privateKey large range coprime signed).symm,
      positive, nonceR, publicMatches⟩

theorem nonce_finite_work (p q generator publicKey hash r s limit : Nat) :
    (nonceCandidates p q generator publicKey hash r s limit).length ≤ limit + 1 := by
  exact (List.length_filter_le _ _).trans (by simp)

theorem matching_public_key_unique (p q generator publicKey hash r s nonce : Nat) (key : Int)
    (positive : 0 < q) (range : 0 ≤ key ∧ key < q) (separated : publicSeparated p q generator)
    (publicMatches : powMod generator key.toNat p = publicKey)
    (observedMatch : powMod generator (keyCandidate hash s r q nonce).toNat p = publicKey) :
    keyCandidate hash s r q nonce = key := by
  have candidateRange := key_candidate_bounds hash s r q nonce positive
  have candidateNat : (keyCandidate hash s r q nonce).toNat < q := by omega
  have keyNat : key.toNat < q := by omega
  have same := separated _ candidateNat _ keyNat (observedMatch.trans publicMatches.symm)
  have castSame := congrArg (fun n : Nat => (n : Int)) same
  simpa only [Int.toNat_of_nonneg candidateRange.1, Int.toNat_of_nonneg range.1] using castSame

theorem first_key_of_complete_list (rows : List (Nat × Int)) (witness : Nat) (key : Int)
    (member : (witness, key) ∈ rows) (allKeys : ∀ row ∈ rows, row.2 = key) :
    rows.head?.map Prod.snd = some key := by
  cases rows with
  | nil => cases member
  | cons first rest =>
    have same := allKeys first (by simp)
    simpa only [List.head?_cons, Option.map_some] using congrArg some same

theorem nonce_first_key (p q generator publicKey hash r s limit nonce : Nat) (key : Int)
    (large : 1 < q) (range : 0 ≤ key ∧ key < q) (coprime : Nat.gcd r q = 1)
    (positive : 0 < nonce) (small : nonce ≤ limit)
    (signed : Congruent ((s : Int) * nonce) ((hash : Int) + key * r) q)
    (nonceR : powMod generator nonce p % q = r)
    (publicMatches : powMod generator key.toNat p = publicKey) (separated : publicSeparated p q generator) :
    (nonceCandidates p q generator publicKey hash r s limit).head?.map Prod.snd = some key := by
  apply first_key_of_complete_list _ nonce key
    (nonce_candidate_complete p q generator publicKey hash r s limit nonce key large range coprime positive small signed nonceR publicMatches)
  intro row member
  obtain ⟨rowNonce, rowKey⟩ := row
  obtain ⟨_, same, _, _, matched⟩ := (nonce_candidates_iff p q generator publicKey hash r s limit rowNonce rowKey).mp member
  rw [same] at matched ⊢
  exact matching_public_key_unique p q generator publicKey hash r s rowNonce key (by omega) range separated publicMatches matched

structure Observation where
  hash : Nat
  r : Nat
  s : Nat
deriving DecidableEq

def allPairs : List Observation → List (Observation × Observation)
  | [] => []
  | first :: rest => rest.map (fun second => (first, second)) ++ allPairs rest

theorem pair_count (records : List Observation) : 2 * (allPairs records).length = records.length * (records.length - 1) := by
  induction records with
  | nil => rfl
  | cons first rest ih =>
    simp only [allPairs, List.length_append, List.length_map, List.length_cons]
    cases rest with
    | nil => simp [allPairs]
    | cons second tail =>
      simp only [List.length_cons] at ih ⊢
      simp only [Nat.add_sub_cancel] at ih ⊢
      nlinarith

theorem pair_at_positions (records : List Observation) (i j : Nat)
    (hi : i < records.length) (hj : j < records.length) (ordered : i < j) :
    (records[i], records[j]) ∈ allPairs records := by
  induction records generalizing i j with
  | nil => simp at hi
  | cons first rest ih =>
    cases i with
    | zero =>
      cases j with
      | zero => omega
      | succ j =>
        have jSmall : j < rest.length := by simpa using hj
        apply List.mem_append_left
        apply List.mem_map.mpr
        exact ⟨rest[j]'jSmall, List.getElem_mem jSmall, rfl⟩
    | succ i =>
      cases j with
      | zero => omega
      | succ j =>
        exact List.mem_append_right _ (ih i j (by simpa using hi) (by simpa using hj) (by omega))

def repeatedCandidate (q : Nat) (first second : Observation) : Nat × Int :=
  let nonce := (recoverNonce first.hash second.hash (signedInverse ((first.s : Int) - second.s) q) q).toNat
  (nonce, keyCandidate first.hash first.s first.r q nonce)

def validPair (p q generator publicKey : Nat) (first second : Observation) : Prop :=
  first.r = second.r ∧ Nat.gcd first.r q = 1 ∧
  Nat.gcd (((first.s : Int) - second.s) % (q : Int)).toNat q = 1 ∧
  0 < (repeatedCandidate q first second).1 ∧
  powMod generator (repeatedCandidate q first second).1 p % q = first.r ∧
  powMod generator (repeatedCandidate q first second).2.toNat p = publicKey

instance (p q generator publicKey : Nat) (first second : Observation) : Decidable (validPair p q generator publicKey first second) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _))

def repeatedCandidates (p q generator publicKey : Nat) (records : List Observation) : List (Nat × Int) :=
  ((allPairs records).filter (fun pair => decide (validPair p q generator publicKey pair.1 pair.2))).map
    (fun pair => repeatedCandidate q pair.1 pair.2)

theorem repeated_candidate_correct (q : Nat) (first second : Observation) (key : Int) (nonce : Nat)
    (large : 1 < q) (keyRange : 0 ≤ key ∧ key < q) (nonceRange : nonce < q)
    (sameR : first.r = second.r) (rUnit : Nat.gcd first.r q = 1)
    (differenceUnit : Nat.gcd (((first.s : Int) - second.s) % (q : Int)).toNat q = 1)
    (firstSigned : Congruent ((first.s : Int) * nonce) ((first.hash : Int) + key * first.r) q)
    (secondSigned : Congruent ((second.s : Int) * nonce) ((second.hash : Int) + key * second.r) q) :
    repeatedCandidate q first second = (nonce, key) := by
  have secondEquation : Congruent ((second.s : Int) * nonce) ((second.hash : Int) + key * first.r) q := by
    simpa only [sameR] using secondSigned
  have difference := subtract_signatures first.hash second.hash key first.r first.s second.s nonce q firstSigned secondEquation
  have recovered := nonce_recovery_exact first.hash second.hash first.s second.s nonce
    (signedInverse ((first.s : Int) - second.s) q) q ⟨by omega, by omega⟩ difference
    (signed_inverse_correct _ q large differenceUnit)
  dsimp only [repeatedCandidate]
  rw [recovered, Int.toNat_natCast, key_candidate_correct _ _ _ _ _ key large keyRange rUnit firstSigned]

theorem repeated_complete (p q generator publicKey : Nat) (records : List Observation) (first second : Observation)
    (key : Int) (nonce : Nat) (pairMember : (first, second) ∈ allPairs records)
    (large : 1 < q) (keyRange : 0 ≤ key ∧ key < q) (nonceRange : nonce < q) (noncePositive : 0 < nonce)
    (sameR : first.r = second.r) (rUnit : Nat.gcd first.r q = 1)
    (differenceUnit : Nat.gcd (((first.s : Int) - second.s) % (q : Int)).toNat q = 1)
    (firstSigned : Congruent ((first.s : Int) * nonce) ((first.hash : Int) + key * first.r) q)
    (secondSigned : Congruent ((second.s : Int) * nonce) ((second.hash : Int) + key * second.r) q)
    (nonceR : powMod generator nonce p % q = first.r) (publicMatches : powMod generator key.toNat p = publicKey) :
    (nonce, key) ∈ repeatedCandidates p q generator publicKey records := by
  have exactPair := repeated_candidate_correct q first second key nonce large keyRange nonceRange sameR rUnit differenceUnit firstSigned secondSigned
  apply List.mem_map.mpr
  refine ⟨(first, second), ?_, exactPair⟩
  apply List.mem_filter.mpr
  refine ⟨pairMember, ?_⟩
  apply decide_eq_true
  dsimp only [validPair]
  rw [exactPair]
  exact ⟨sameR, rUnit, differenceUnit, noncePositive, nonceR, publicMatches⟩

theorem repeated_finite_work (p q generator publicKey : Nat) (records : List Observation) :
    (repeatedCandidates p q generator publicKey records).length ≤ (allPairs records).length := by
  simp only [repeatedCandidates, List.length_map]
  exact List.length_filter_le _ _

theorem repeated_first_key (p q generator publicKey : Nat) (records : List Observation) (key : Int) (nonce : Nat)
    (member : (nonce, key) ∈ repeatedCandidates p q generator publicKey records)
    (positive : 0 < q) (range : 0 ≤ key ∧ key < q)
    (publicMatches : powMod generator key.toNat p = publicKey) (separated : publicSeparated p q generator) :
    (repeatedCandidates p q generator publicKey records).head?.map Prod.snd = some key := by
  apply first_key_of_complete_list _ nonce key member
  intro row rowMember
  obtain ⟨pair, pairMember, rowEqual⟩ := List.mem_map.mp rowMember
  obtain ⟨_, valid⟩ := List.mem_filter.mp pairMember
  have matched : validPair p q generator publicKey pair.1 pair.2 := of_decide_eq_true valid
  rw [← rowEqual]
  exact matching_public_key_unique p q generator publicKey pair.1.hash pair.1.r pair.1.s
    (repeatedCandidate q pair.1 pair.2).1 key positive range separated publicMatches matched.2.2.2.2.2

theorem equal_s_rejected (p q generator publicKey : Nat) (first second : Observation)
    (large : 1 < q) (equal : first.s = second.s) : ¬validPair p q generator publicKey first second := by
  intro accepted
  have unit := accepted.2.2.1
  rw [equal, Int.sub_self, Int.zero_emod, Int.toNat_zero, Nat.gcd_zero_left] at unit
  omega

theorem nonunit_difference_rejected (p q generator publicKey : Nat) (first second : Observation)
    (nonunit : Nat.gcd (((first.s : Int) - second.s) % (q : Int)).toNat q ≠ 1) :
    ¬validPair p q generator publicKey first second := fun accepted => nonunit accepted.2.2.1

def Bad43 (p q generator publicKey hash r s limit : Nat) (key : Int) : Prop :=
  (nonceCandidates p q generator publicKey hash r s limit).head?.map Prod.snd ≠ some key ∨
  ¬(nonceCandidates p q generator publicKey hash r s limit).length ≤ limit + 1

theorem no_bad_43 (p q generator publicKey hash r s limit nonce : Nat) (key : Int)
    (large : 1 < q) (range : 0 ≤ key ∧ key < q) (coprime : Nat.gcd r q = 1)
    (positive : 0 < nonce) (small : nonce ≤ limit)
    (signed : Congruent ((s : Int) * nonce) ((hash : Int) + key * r) q)
    (nonceR : powMod generator nonce p % q = r)
    (publicMatches : powMod generator key.toNat p = publicKey) (separated : publicSeparated p q generator) :
    ¬Bad43 p q generator publicKey hash r s limit key := by
  rintro (wrongOrNone | work)
  · exact wrongOrNone (nonce_first_key p q generator publicKey hash r s limit nonce key large range coprime positive small signed nonceR publicMatches separated)
  · exact work (nonce_finite_work p q generator publicKey hash r s limit)

def Bad44 (p q generator publicKey : Nat) (records : List Observation) (key : Int) : Prop :=
  (repeatedCandidates p q generator publicKey records).head?.map Prod.snd ≠ some key ∨
  ¬(repeatedCandidates p q generator publicKey records).length ≤ (allPairs records).length ∨
  2 * (allPairs records).length ≠ records.length * (records.length - 1)

theorem no_bad_44 (p q generator publicKey : Nat) (records : List Observation) (first second : Observation)
    (key : Int) (nonce : Nat) (pairMember : (first, second) ∈ allPairs records)
    (large : 1 < q) (keyRange : 0 ≤ key ∧ key < q) (nonceRange : nonce < q) (noncePositive : 0 < nonce)
    (sameR : first.r = second.r) (rUnit : Nat.gcd first.r q = 1)
    (differenceUnit : Nat.gcd (((first.s : Int) - second.s) % (q : Int)).toNat q = 1)
    (firstSigned : Congruent ((first.s : Int) * nonce) ((first.hash : Int) + key * first.r) q)
    (secondSigned : Congruent ((second.s : Int) * nonce) ((second.hash : Int) + key * second.r) q)
    (nonceR : powMod generator nonce p % q = first.r)
    (publicMatches : powMod generator key.toNat p = publicKey) (separated : publicSeparated p q generator) :
    ¬Bad44 p q generator publicKey records key := by
  have member := repeated_complete p q generator publicKey records first second key nonce pairMember
    large keyRange nonceRange noncePositive sameR rUnit differenceUnit firstSigned secondSigned nonceR publicMatches
  rintro (wrongOrNone | work | pairWork)
  · exact wrongOrNone (repeated_first_key p q generator publicKey records key nonce member (by omega) keyRange publicMatches separated)
  · exact work (repeated_finite_work p q generator publicKey records)
  · exact pairWork (pair_count records)

end Cryptopals.NonceSearchEntry
