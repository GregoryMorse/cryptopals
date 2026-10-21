import ModularArithmetic
import Mathlib.Data.Nat.ChineseRemainder
import Mathlib.Data.ZMod.Units
import Mathlib.Tactic.NormNum
import Mathlib.Tactic.NormNum.Prime
import Reliability

/-! Small-subgroup confinement exposes one exact residue per accepted MAC. -/
namespace Cryptopals.SubgroupConfinement

open Cryptopals.ModularArithmetic
set_option linter.style.haveILetI false

/-- Alice's and Bob's modular Diffie-Hellman shared values agree even before
    imposing the subgroup-order bounds on their private exponents. -/
theorem honest_shared_key (generator alice bob modulus : Nat) :
    powMod (powMod generator alice modulus) bob modulus =
      powMod (powMod generator bob modulus) alice modulus := by
  rw [nested_power, nested_power, Nat.mul_comm alice bob]

/-- The forced element is outside the honest generator's subgroup: every
    honest public key has period dividing q, while h's order does not. -/
theorem forced_element_is_invalid {G : Type*} [Group G]
    (g h : G) (q r exponent : Nat)
    (generatorPeriod : g ^ q = 1)
    (forcedOrder : orderOf h = r) (notDivisor : ¬r ∣ q) :
    h ≠ g ^ exponent := by
  intro alleged
  have forcedPeriod : h ^ q = 1 := by
    rw [alleged, ← pow_mul, Nat.mul_comm exponent q, pow_mul,
      generatorPeriod, one_pow]
  apply notDivisor
  rw [← forcedOrder]
  exact orderOf_dvd_of_pow_eq_one forcedPeriod

def factors : List Nat :=
  [2, 3, 5, 109, 7963, 8539, 20641, 38833, 39341, 46337, 51977, 54319]

theorem factors_pairwise : factors.Pairwise Nat.Coprime := by decide

theorem factors_nonzero : ∀ r ∈ factors, r ≠ 0 := by
  simp [factors]

theorem factors_product :
    factors.prod = 917274756331895975214846320384913099570 := by decide

theorem product_exceeds_order :
    236234353446506858198510045061214171961 < factors.prod := by
  rw [factors_product]
  decide

theorem wrong_tag_comparisons :
    (2 - 1) + (3 - 1) + (5 - 1) + (109 - 1) +
    (7963 - 1) + (8539 - 1) + (20641 - 1) +
    (38833 - 1) + (39341 - 1) + (46337 - 1) +
    (51977 - 1) + (54319 - 1) = 268057 := by decide

/-- Conditional random-256-bit-tag model. This is a budget theorem, not a
    claim that SHA-256/HMAC is a proved random function. -/
theorem uniform_tag_collision_budget :
    Cryptopals.Reliability.MeetsUnionBound 268057 1 (2 ^ 256) 1 128 := by
  unfold Cryptopals.Reliability.MeetsUnionBound
  decide

/-- The same finite first-match scan as the two host implementations.
    The tag function abstracts the byte encoding and HMAC primitive. -/
def scanTags {G Tag : Type*} [CommGroup G] [DecidableEq Tag]
    (base : G) (order : Nat) (tag : G → Tag) (secret : Nat) : Option Nat :=
  (List.range order).find? (fun guess =>
    decide (tag (base ^ guess) = tag (base ^ secret)))

/-- Exhaustion is impossible: the true residue is in the scanned range.
    Wrong-first-match is excluded by the explicit no-collision premise. -/
theorem scan_tags_recovers_residue {G Tag : Type*} [CommGroup G]
    [DecidableEq Tag] (base : G) (order secret : Nat) (tag : G → Tag)
    (positive : 0 < order) (baseOrder : orderOf base = order)
    (noCollision : ∀ a b, a < order → b < order →
      tag (base ^ a) = tag (base ^ b) → a = b) :
    scanTags base order tag secret = some (secret % order) := by
  have residueWithin : secret % order < order := Nat.mod_lt secret positive
  have correctTag : tag (base ^ (secret % order)) = tag (base ^ secret) := by
    rw [← baseOrder, pow_mod_orderOf]
  apply List.find?_range_eq_some.mpr
  refine ⟨by simpa using correctTag, List.mem_range.mpr residueWithin, ?_⟩
  intro guess earlier
  by_contra accepted
  have matchTag : tag (base ^ guess) = tag (base ^ secret) := by
    simpa using accepted
  have exact := noCollision guess (secret % order)
    (lt_trans earlier residueWithin) residueWithin (by
      rw [correctTag]
      exact matchTag)
  omega

/-- Prime-order candidate certification matches the host's two acceptance
    tests. The group element is supplied as a unit; primality and its period
    and nonidentity are checked independently. -/
theorem accepted_prime_order_candidate {G : Type*} [Group G]
    (h : G) (r : Nat) (prime : r.Prime)
    (period : h ^ r = 1) (nonidentity : h ≠ 1) :
    orderOf h = r := by
  haveI : Fact r.Prime := ⟨prime⟩
  exact orderOf_eq_prime period nonidentity

def crtCandidate (residue : Nat → Nat) : Nat :=
  Nat.chineseRemainderOfList residue (fun r => r) factors factors_pairwise

/-- The generalized CRT loop of each host specializes to this canonical
    pairwise-coprime CRT problem. This theorem proves the mathematical result
    from the exact residues that finite tag scans return. -/
theorem crt_recovers_bounded_secret (secret : Nat)
    (bounded : secret < 236234353446506858198510045061214171961) :
    crtCandidate (fun r => secret % r) = secret := by
  have congruent := Nat.chineseRemainderOfList_modEq_unique
    (fun r => secret % r) (fun r => r) factors factors_pairwise
    (z := secret) (by
      intro r member
      exact (Nat.mod_mod secret r).symm)
  have candidateWithin :
      crtCandidate (fun r => secret % r) < factors.prod :=
    Nat.chineseRemainderOfList_lt_prod _ _ factors factors_pairwise
      factors_nonzero
  have secretWithin : secret < factors.prod :=
    lt_trans bounded product_exceeds_order
  change secret % factors.prod =
    crtCandidate (fun r => secret % r) % factors.prod at congruent
  rw [Nat.mod_eq_of_lt secretWithin,
    Nat.mod_eq_of_lt candidateWithin] at congruent
  exact congruent.symm

/-- Compose the finite scans and CRT for every bounded secret. The only
    cryptographic premise is that observed tags distinguish tested powers. -/
theorem complete_recovery {G Tag : Type*} [CommGroup G] [DecidableEq Tag]
    (bases : Nat → G) (tag : Nat → G → Tag) (secret : Nat)
    (bounded : secret < 236234353446506858198510045061214171961)
    (orders : ∀ r ∈ factors, orderOf (bases r) = r)
    (noCollision : ∀ r ∈ factors, ∀ a b, a < r → b < r →
      tag r ((bases r) ^ a) = tag r ((bases r) ^ b) → a = b) :
    crtCandidate (fun r => (scanTags (bases r) r (tag r) secret).getD 0) =
      secret := by
  have scans : ∀ r ∈ factors,
      (scanTags (bases r) r (tag r) secret).getD 0 = secret % r := by
    intro r member
    have positive : 0 < r := Nat.pos_of_ne_zero (factors_nonzero r member)
    rw [scan_tags_recovers_residue (bases r) r secret (tag r)
      positive (orders r member) (noCollision r member)]
    rfl
  have congruent := Nat.chineseRemainderOfList_modEq_unique
    (fun r => (scanTags (bases r) r (tag r) secret).getD 0)
    (fun r => r) factors factors_pairwise (z := secret) (by
      intro r member
      rw [scans r member]
      exact (Nat.mod_mod secret r).symm)
  have candidateWithin :
      crtCandidate (fun r =>
        (scanTags (bases r) r (tag r) secret).getD 0) < factors.prod :=
    Nat.chineseRemainderOfList_lt_prod _ _ factors factors_pairwise
      factors_nonzero
  have secretWithin : secret < factors.prod :=
    lt_trans bounded product_exceeds_order
  change secret % factors.prod =
    crtCandidate (fun r =>
      (scanTags (bases r) r (tag r) secret).getD 0) % factors.prod at congruent
  rw [Nat.mod_eq_of_lt secretWithin,
    Nat.mod_eq_of_lt candidateWithin] at congruent
  exact congruent.symm

def fieldModulus : Nat :=
  7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771

def baseOrder : Nat := 236234353446506858198510045061214171961

def cofactor : Nat := (fieldModulus - 1) / baseOrder

theorem base_order_divides_field_order :
    (fieldModulus - 1) % baseOrder = 0 := by decide

theorem official_cofactor :
    cofactor =
      30477252323177606811760882179058908038824640750610513771646768011063128035873508507547741559514324673960576895059570 := by
  decide

def hostCandidate (r : Nat) : Nat := if r = 3 then 5 else 2

def hostElement (r : Nat) : Nat :=
  powMod (hostCandidate r) ((fieldModulus - 1) / r) fieldModulus

theorem factor_primes : ∀ r ∈ factors, r.Prime := by
  intro r member
  simp only [factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl
  all_goals norm_num

theorem factor_divides_field_order :
    ∀ r ∈ factors, (fieldModulus - 1) % r = 0 := by decide

theorem factors_divide_cofactor :
    ∀ r ∈ factors, cofactor % r = 0 := by decide

theorem no_factor_divides_base_order :
    ∀ r ∈ factors, ¬r ∣ baseOrder := by
  intro r member divides
  have remainder : baseOrder % r ≠ 0 := by
    have all : ∀ s ∈ factors, baseOrder % s ≠ 0 := by decide
    exact all r member
  exact remainder (Nat.mod_eq_zero_of_dvd divides)

theorem host_element_period_and_nonidentity :
    ∀ r ∈ factors,
      powMod (hostElement r) r fieldModulus = 1 ∧
      hostElement r % fieldModulus ≠ 1 := by
  decide +kernel

theorem host_element_coprime :
    ∀ r ∈ factors, (hostElement r).Coprime fieldModulus := by
  decide +kernel

private def hostUnit (r : Nat) (member : r ∈ factors) :
    (ZMod fieldModulus)ˣ :=
  ZMod.unitOfCoprime (hostElement r) (host_element_coprime r member)

theorem host_element_exact_order (r : Nat) (member : r ∈ factors) :
    orderOf (hostUnit r member) = r := by
  haveI : Fact r.Prime := ⟨factor_primes r member⟩
  have checks := host_element_period_and_nonidentity r member
  have periodZ : (hostElement r : ZMod fieldModulus) ^ r = 1 := by
    have casted := congrArg (fun n : Nat => (n : ZMod fieldModulus)) checks.1
    rw [powMod_eq, ZMod.natCast_mod, Nat.cast_pow] at casted
    exact casted
  have periodUnit : (hostUnit r member) ^ r = 1 := by
    apply Units.ext
    simpa [hostUnit, ZMod.coe_unitOfCoprime] using periodZ
  have nonidentityZ : (hostElement r : ZMod fieldModulus) ≠ 1 := by
    intro h
    apply checks.2
    have casted := congrArg ZMod.val h
    rw [ZMod.val_natCast, ZMod.val_one_eq_one_mod] at casted
    have oneMod : 1 % fieldModulus = 1 := by norm_num [fieldModulus]
    exact casted.trans oneMod
  have nonidentityUnit : hostUnit r member ≠ 1 := by
    intro h
    apply nonidentityZ
    have casted := congrArg
      (fun u : (ZMod fieldModulus)ˣ => (u : ZMod fieldModulus)) h
    simpa [hostUnit, ZMod.coe_unitOfCoprime] using casted
  exact accepted_prime_order_candidate _ _ (factor_primes r member)
    periodUnit nonidentityUnit

def certifiedHostBase (r : Nat) : (ZMod fieldModulus)ˣ :=
  if member : r ∈ factors then hostUnit r member else 1

theorem certified_host_order (r : Nat) (member : r ∈ factors) :
    orderOf (certifiedHostBase r) = r := by
  simp only [certifiedHostBase, dite_eq_left member]
  exact host_element_exact_order r member

theorem host_recovers_every_secret {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → (ZMod fieldModulus)ˣ → Tag) (secret : Nat)
    (bounded : secret < 236234353446506858198510045061214171961)
    (noCollision : ∀ r ∈ factors, ∀ a b, a < r → b < r →
      tag r ((certifiedHostBase r) ^ a) =
        tag r ((certifiedHostBase r) ^ b) → a = b) :
    crtCandidate (fun r =>
      (scanTags (certifiedHostBase r) r (tag r) secret).getD 0) = secret := by
  exact complete_recovery certifiedHostBase tag secret bounded
    certified_host_order noCollision

theorem official_secret_in_range :
    193627800198313205414788639547381244731 <
      236234353446506858198510045061214171961 := by decide

theorem official_residues :
    factors.map (fun r => 193627800198313205414788639547381244731 % r) =
      [1, 2, 1, 48, 7498, 956, 3095, 24199, 5259, 12184, 14479, 28109] := by
  decide

theorem host_first_candidate :
    powMod 2 ((fieldModulus - 1) / 3) fieldModulus = 1 ∧
    powMod 3 ((fieldModulus - 1) / 3) fieldModulus = 1 ∧
    powMod 4 ((fieldModulus - 1) / 3) fieldModulus = 1 := by
  decide +kernel

def oracleAccepts (secret order guess : Nat) : Bool := secret % order == guess

theorem accepted_guess_is_residue (secret order guess : Nat)
    (accepted : oracleAccepts secret order guess = true) : secret % order = guess := by
  simpa [oracleAccepts] using accepted

theorem product_above_secret_is_unique (secret recovered product : Nat)
    (secretBound : secret < product) (recoveredBound : recovered < product)
    (sameResidue : secret % product = recovered % product) : secret = recovered := by
  rw [Nat.mod_eq_of_lt secretBound, Nat.mod_eq_of_lt recoveredBound] at sameResidue
  exact sameResidue

theorem official_generator_has_stated_order :
    Cryptopals.ModularArithmetic.powMod
      4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184896212352329118608100083187535033402010599512641674644143
      236234353446506858198510045061214171961
      7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592910475480089726140708102474957429903531369589969318716771 = 1 := by
  decide +kernel


def run : IO Unit := IO.println "57: subgroup residues and uniqueness proved"
end Cryptopals.SubgroupConfinement
