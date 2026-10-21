import Solution8_58
import Reliability
import Mathlib.Data.Nat.ChineseRemainder

/-! Concrete small-subgroup witnesses selected by the Challenge 58 host. -/
namespace Cryptopals.Confinement58

open Cryptopals.Kangaroo Cryptopals.ModularArithmetic

set_option linter.style.haveILetI false in
theorem certified_prime_order (element order : Nat)
    (prime : order.Prime)
    (coprime : element.Coprime fieldModulus)
    (period : powMod element order fieldModulus = 1)
    (nonidentity : element % fieldModulus ≠ 1) :
    orderOf (ZMod.unitOfCoprime element coprime) = order := by
  haveI : Fact order.Prime := ⟨prime⟩
  have periodZ : (element : ZMod fieldModulus) ^ order = 1 := by
    have casted := congrArg (fun n : Nat => (n : ZMod fieldModulus)) period
    rw [modular_power_cast] at casted
    exact casted
  have periodUnit : (ZMod.unitOfCoprime element coprime) ^ order = 1 := by
    apply Units.ext
    simpa [ZMod.coe_unitOfCoprime] using periodZ
  have nonidentityZ : (element : ZMod fieldModulus) ≠ 1 := by
    intro h
    apply nonidentity
    have casted := congrArg ZMod.val h
    rw [ZMod.val_natCast, ZMod.val_one_eq_one_mod] at casted
    have oneMod : 1 % fieldModulus = 1 := by norm_num [fieldModulus]
    exact casted.trans oneMod
  have nonidentityUnit : ZMod.unitOfCoprime element coprime ≠ 1 := by
    intro h
    apply nonidentityZ
    have casted := congrArg
      (fun u : (ZMod fieldModulus)ˣ => (u : ZMod fieldModulus)) h
    simpa [ZMod.coe_unitOfCoprime] using casted
  exact orderOf_eq_prime periodUnit nonidentityUnit

private def witness2 : Nat := fieldModulus - 1

set_option maxRecDepth 16384 in
theorem witness2_from_host_candidate :
    powMod 5 ((fieldModulus - 1) / 2) fieldModulus = witness2 := by
  norm_num [powMod, fieldModulus, witness2]

theorem witness2_coprime : witness2.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness2, fieldModulus]

theorem witness2_period : powMod witness2 2 fieldModulus = 1 := by
  decide +kernel

theorem witness2_nonidentity : witness2 % fieldModulus ≠ 1 := by
  norm_num [witness2, fieldModulus]

theorem witness2_exact_order :
    orderOf (ZMod.unitOfCoprime witness2 witness2_coprime) = 2 := by
  exact certified_prime_order witness2 2 (by norm_num) witness2_coprime
    witness2_period witness2_nonidentity

private def witness12457 : Nat := 7278049804973216327075538557572988411602074929501146251672627718217866767926242674640682182576001520155523859886325933080403573908239831360493950390069862

set_option maxRecDepth 16384 in
theorem witness12457_from_host_candidate :
    powMod 2 ((fieldModulus - 1) / 12457) fieldModulus = witness12457 := by
  norm_num [powMod, fieldModulus, witness12457]

theorem witness12457_coprime : witness12457.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness12457, fieldModulus]

theorem witness12457_period : powMod witness12457 12457 fieldModulus = 1 := by
  decide +kernel

theorem witness12457_nonidentity : witness12457 % fieldModulus ≠ 1 := by
  norm_num [witness12457, fieldModulus]

theorem witness12457_exact_order :
    orderOf (ZMod.unitOfCoprime witness12457 witness12457_coprime) = 12457 := by
  exact certified_prime_order witness12457 12457 (by norm_num) witness12457_coprime
    witness12457_period witness12457_nonidentity

private def witness14741 : Nat := 6038569916524302315443796075925686877225178802398646992659704753266440756400100864314951582926501353401999256101879044506792190338061235863220677634859365

set_option maxRecDepth 16384 in
theorem witness14741_from_host_candidate :
    powMod 2 ((fieldModulus - 1) / 14741) fieldModulus = witness14741 := by
  norm_num [powMod, fieldModulus, witness14741]

theorem witness14741_coprime : witness14741.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness14741, fieldModulus]

theorem witness14741_period : powMod witness14741 14741 fieldModulus = 1 := by
  decide +kernel

theorem witness14741_nonidentity : witness14741 % fieldModulus ≠ 1 := by
  norm_num [witness14741, fieldModulus]

theorem witness14741_exact_order :
    orderOf (ZMod.unitOfCoprime witness14741 witness14741_coprime) = 14741 := by
  exact certified_prime_order witness14741 14741 (by norm_num) witness14741_coprime
    witness14741_period witness14741_nonidentity

private def witness18061 : Nat := 2533825195476604968531387579574381566056439541531681507850081867877754975672109531681137723245921025943335037171376967349348000387463760504390854753716534

set_option maxRecDepth 16384 in
theorem witness18061_from_host_candidate :
    powMod 2 ((fieldModulus - 1) / 18061) fieldModulus = witness18061 := by
  norm_num [powMod, fieldModulus, witness18061]

theorem witness18061_coprime : witness18061.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness18061, fieldModulus]

theorem witness18061_period : powMod witness18061 18061 fieldModulus = 1 := by
  decide +kernel

theorem witness18061_nonidentity : witness18061 % fieldModulus ≠ 1 := by
  norm_num [witness18061, fieldModulus]

theorem witness18061_exact_order :
    orderOf (ZMod.unitOfCoprime witness18061 witness18061_coprime) = 18061 := by
  exact certified_prime_order witness18061 18061 (by norm_num) witness18061_coprime
    witness18061_period witness18061_nonidentity

private def witness31193 : Nat := 6858967672109849548010774843851814691950203510631366417964730222017956781334603241474475893047018317055001258582607574200315877793282186570055650245855378

set_option maxRecDepth 16384 in
theorem witness31193_from_host_candidate :
    powMod 2 ((fieldModulus - 1) / 31193) fieldModulus = witness31193 := by
  norm_num [powMod, fieldModulus, witness31193]

theorem witness31193_coprime : witness31193.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness31193, fieldModulus]

theorem witness31193_period : powMod witness31193 31193 fieldModulus = 1 := by
  decide +kernel

theorem witness31193_nonidentity : witness31193 % fieldModulus ≠ 1 := by
  norm_num [witness31193, fieldModulus]

theorem witness31193_exact_order :
    orderOf (ZMod.unitOfCoprime witness31193 witness31193_coprime) = 31193 := by
  exact certified_prime_order witness31193 31193 (by norm_num) witness31193_coprime
    witness31193_period witness31193_nonidentity

private def witness33941 : Nat := 6794707820492548004748945743588061763793715841839606498725539942772194155012746492410408435386939787043602338245872770338096864408030474355361489557898869

set_option maxRecDepth 16384 in
theorem witness33941_from_host_candidate :
    powMod 2 ((fieldModulus - 1) / 33941) fieldModulus = witness33941 := by
  norm_num [powMod, fieldModulus, witness33941]

theorem witness33941_coprime : witness33941.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness33941, fieldModulus]

theorem witness33941_period : powMod witness33941 33941 fieldModulus = 1 := by
  decide +kernel

theorem witness33941_nonidentity : witness33941 % fieldModulus ≠ 1 := by
  norm_num [witness33941, fieldModulus]

theorem witness33941_exact_order :
    orderOf (ZMod.unitOfCoprime witness33941 witness33941_coprime) = 33941 := by
  exact certified_prime_order witness33941 33941 (by norm_num) witness33941_coprime
    witness33941_period witness33941_nonidentity

private def witness63803 : Nat := 2134880053068814369007653284686389954489847178133738077076314038362471617210442770924200138568641284850018216300331286153702630030169796445979543983345247

set_option maxRecDepth 16384 in
theorem witness63803_from_host_candidate :
    powMod 2 ((fieldModulus - 1) / 63803) fieldModulus = witness63803 := by
  norm_num [powMod, fieldModulus, witness63803]

theorem witness63803_coprime : witness63803.Coprime fieldModulus := by
  norm_num [Nat.Coprime, witness63803, fieldModulus]

theorem witness63803_period : powMod witness63803 63803 fieldModulus = 1 := by
  decide +kernel

theorem witness63803_nonidentity : witness63803 % fieldModulus ≠ 1 := by
  norm_num [witness63803, fieldModulus]

theorem witness63803_exact_order :
    orderOf (ZMod.unitOfCoprime witness63803 witness63803_coprime) = 63803 := by
  exact certified_prime_order witness63803 63803 (by norm_num) witness63803_coprime
    witness63803_period witness63803_nonidentity

/-- Seven exhaustive subgroup scans compare at most this many incorrect tags.
    The following bound is conditional on a 256-bit uniform-tag model; it does
    not assert a proved distribution for the actual HMAC-SHA256 implementation. -/
theorem wrong_tag_comparisons :
    (2 - 1) + (12457 - 1) + (14741 - 1) + (18061 - 1) +
      (31193 - 1) + (33941 - 1) + (63803 - 1) = 174191 := by
  decide

theorem uniform_tag_collision_budget :
    Cryptopals.Reliability.MeetsUnionBound 174191 1 (2 ^ 256) 1 128 := by
  unfold Cryptopals.Reliability.MeetsUnionBound
  decide

def scanTags {G Tag : Type*} [CommGroup G] [DecidableEq Tag]
    (base : G) (order : Nat) (tag : G → Tag) (secret : Nat) : Option Nat :=
  (List.range order).find? (fun guess =>
    decide (tag (base ^ guess) = tag (base ^ secret)))

theorem matching_tag_identifies_residue {G Tag : Type*} [CommGroup G]
    (base : G) (order secret guess : Nat) (tag : G → Tag)
    (positive : 0 < order) (baseOrder : orderOf base = order)
    (noCollision : ∀ a b, a < order → b < order →
      tag (base ^ a) = tag (base ^ b) → a = b)
    (guessWithin : guess < order)
    (tagMatch : tag (base ^ guess) = tag (base ^ secret)) :
    guess = secret % order := by
  have reduced : base ^ (secret % order) = base ^ secret := by
    rw [← baseOrder]
    exact pow_mod_orderOf base secret
  apply noCollision guess (secret % order) guessWithin
    (Nat.mod_lt secret positive)
  rw [reduced]
  exact tagMatch

/-- A faithful finite first-match scan of subgroup MAC candidates. The
    injectivity premise is a model assumption, not a property proved of HMAC. -/
theorem scan_tags_recovers_residue {G Tag : Type*} [CommGroup G]
    [DecidableEq Tag] (base : G) (order secret : Nat) (tag : G → Tag)
    (positive : 0 < order) (baseOrder : orderOf base = order)
    (noCollision : ∀ a b, a < order → b < order →
      tag (base ^ a) = tag (base ^ b) → a = b) :
    scanTags base order tag secret = some (secret % order) := by
  have residueWithin : secret % order < order := Nat.mod_lt secret positive
  have correctTag : tag (base ^ (secret % order)) = tag (base ^ secret) := by
    rw [← baseOrder]
    rw [pow_mod_orderOf]
  apply List.find?_range_eq_some.mpr
  refine ⟨by simpa using correctTag, List.mem_range.mpr residueWithin, ?_⟩
  intro guess earlier
  by_contra accepted
  have matchTag : tag (base ^ guess) = tag (base ^ secret) := by
    simpa using accepted
  have exact := matching_tag_identifies_residue base order secret guess tag
    positive baseOrder noCollision (lt_trans earlier residueWithin) matchTag
  omega

def factors : List Nat := [2, 12457, 14741, 18061, 31193, 33941, 63803]

theorem factors_pairwise : factors.Pairwise Nat.Coprime := by decide

theorem factors_nonzero : ∀ r ∈ factors, r ≠ 0 := by
  simp [factors]

theorem factors_product : factors.prod = confinementModulus := by
  decide

def hostBase (r : Nat) : (ZMod fieldModulus)ˣ :=
  if r = 2 then ZMod.unitOfCoprime witness2 witness2_coprime
  else if r = 12457 then ZMod.unitOfCoprime witness12457 witness12457_coprime
  else if r = 14741 then ZMod.unitOfCoprime witness14741 witness14741_coprime
  else if r = 18061 then ZMod.unitOfCoprime witness18061 witness18061_coprime
  else if r = 31193 then ZMod.unitOfCoprime witness31193 witness31193_coprime
  else if r = 33941 then ZMod.unitOfCoprime witness33941 witness33941_coprime
  else if r = 63803 then ZMod.unitOfCoprime witness63803 witness63803_coprime
  else 1

theorem host_base_order (r : Nat) (member : r ∈ factors) :
    orderOf (hostBase r) = r := by
  simp only [factors, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals simp [hostBase, witness2_exact_order, witness12457_exact_order,
    witness14741_exact_order, witness18061_exact_order,
    witness31193_exact_order, witness33941_exact_order,
    witness63803_exact_order]

def crtCandidate (residue : Nat → Nat) : Nat :=
  Nat.chineseRemainderOfList residue (fun r => r) factors factors_pairwise

theorem scanned_crt_is_secret_residue {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → (ZMod fieldModulus)ˣ → Tag) (secret : Nat)
    (noCollision : ∀ r ∈ factors, ∀ a b, a < r → b < r →
      tag r ((hostBase r) ^ a) = tag r ((hostBase r) ^ b) → a = b) :
    crtCandidate (fun r =>
      (scanTags (hostBase r) r (tag r) secret).getD 0) =
        secret % confinementModulus := by
  have scans : ∀ r ∈ factors,
      (scanTags (hostBase r) r (tag r) secret).getD 0 = secret % r := by
    intro r member
    have positive : 0 < r := Nat.pos_of_ne_zero (factors_nonzero r member)
    rw [scan_tags_recovers_residue (hostBase r) r secret (tag r)
      positive (host_base_order r member) (noCollision r member)]
    rfl
  have congruent := Nat.chineseRemainderOfList_modEq_unique
    (fun r => (scanTags (hostBase r) r (tag r) secret).getD 0)
    (fun r => r) factors factors_pairwise (z := secret) (by
      intro r member
      rw [scans r member]
      exact (Nat.mod_mod secret r).symm)
  have candidateWithin :
      crtCandidate (fun r =>
        (scanTags (hostBase r) r (tag r) secret).getD 0) < factors.prod :=
    Nat.chineseRemainderOfList_lt_prod _ _ factors factors_pairwise
      factors_nonzero
  change secret % factors.prod =
    crtCandidate (fun r =>
      (scanTags (hostBase r) r (tag r) secret).getD 0) % factors.prod at congruent
  rw [Nat.mod_eq_of_lt candidateWithin] at congruent
  rw [factors_product] at congruent
  exact congruent.symm

/-- The actual seven finite scans, CRT, deterministic bounded-log fallback,
    and residue-plus-quotient reconstruction compose for every private scalar
    in the official base subgroup range. Kangaroo is an optional fast route. -/
theorem full_host_recovery {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → (ZMod fieldModulus)ˣ → Tag) (secret : Nat)
    (within : secret < subgroupOrder)
    (noCollision : ∀ r ∈ factors, ∀ a b, a < r → b < r →
      tag r ((hostBase r) ^ a) = tag r ((hostBase r) ^ b) → a = b) :
    let residue := crtCandidate (fun r =>
      (scanTags (hostBase r) r (tag r) secret).getD 0)
    let upper := (subgroupOrder - 1 - residue) / confinementModulus
    let quotient := IncrementalBabyTable.walkHostBoundedLog
      (generatorUnit ^ confinementModulus)
      (generatorUnit ^ secret / generatorUnit ^ residue) upper
    quotient = some (secret / confinementModulus) ∧
      residue + secret / confinementModulus * confinementModulus = secret := by
  dsimp only
  rw [scanned_crt_is_secret_residue tag secret noCollision]
  exact ⟨confinement_quotient_exact secret within,
    quotient_reconstruction secret confinementModulus⟩

/-- Either a checked kangaroo candidate or the complete fallback now gives
    the same end-to-end secret. No probability of walk failure enters the
    result; only subgroup-tag separation remains a cryptographic premise. -/
theorem full_host_recovery_with_fast {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → (ZMod fieldModulus)ˣ → Tag) (secret : Nat)
    (within : secret < subgroupOrder) (fast : Option Nat)
    (noCollision : ∀ r ∈ factors, ∀ a b, a < r → b < r →
      tag r ((hostBase r) ^ a) = tag r ((hostBase r) ^ b) → a = b) :
    let residue := crtCandidate (fun r =>
      (scanTags (hostBase r) r (tag r) secret).getD 0)
    let upper := (subgroupOrder - 1 - residue) / confinementModulus
    let quotient := checkedKangarooOrFallback
      (generatorUnit ^ confinementModulus)
      (generatorUnit ^ secret / generatorUnit ^ residue) upper fast
    quotient = some (secret / confinementModulus) ∧
      residue + secret / confinementModulus * confinementModulus = secret := by
  dsimp only
  rw [scanned_crt_is_secret_residue tag secret noCollision]
  exact ⟨confinement_quotient_checked_fast secret within fast,
    quotient_reconstruction secret confinementModulus⟩

theorem failed_or_exhausted_recovery_implies_bad_tag
    {Tag : Type*} [DecidableEq Tag]
    (tag : Nat → (ZMod fieldModulus)ˣ → Tag) (secret : Nat)
    (within : secret < subgroupOrder) (fast : Option Nat)
    (failure :
      let residue := crtCandidate (fun r =>
        (scanTags (hostBase r) r (tag r) secret).getD 0)
      let upper := (subgroupOrder - 1 - residue) / confinementModulus
      checkedKangarooOrFallback
        (generatorUnit ^ confinementModulus)
        (generatorUnit ^ secret / generatorUnit ^ residue) upper fast ≠
          some (secret / confinementModulus)) :
    ¬(∀ r ∈ factors, ∀ a b, a < r → b < r →
      tag r ((hostBase r) ^ a) = tag r ((hostBase r) ^ b) → a = b) := by
  intro separated
  exact failure (full_host_recovery_with_fast tag secret within fast separated).1

end Cryptopals.Confinement58
