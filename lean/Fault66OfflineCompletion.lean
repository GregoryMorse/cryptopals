import ConcreteChallenge60Base
import Fault66IndexedScan
import IncrementalBabyTable
import Solution8_66

set_option autoImplicit false

/-! Challenge 66 explicitly permits an offline discrete logarithm after any
known MSB prefix. A bounded baby-step/giant-step search removes fault-point
exhaustion for the published 32-bit scalar range, without a SHA hazard law. -/
namespace Cryptopals.Fault66OfflineCompletion

def hostPrefixValue (bits : List Bool) : Nat :=
  bits.foldl (fun value bit => (value <<< 1) ||| bit.toNat) 0

theorem host_shift_or_bit (value : Nat) (bit : Bool) :
    (value <<< 1) ||| bit.toNat =
      2 * value + if bit then 1 else 0 := by
  cases bit
  · simp [Nat.shiftLeft_eq, Nat.mul_comm]
  · have disjoint := Nat.shiftLeft_add_eq_or_of_lt
      (a := value) (i := 1) (b := 1) (by decide)
    simpa [Nat.shiftLeft_eq, Nat.mul_comm] using disjoint.symm

theorem host_prefix_matches_fault_coefficient (known : List Bool) :
    hostPrefixValue (true :: known) =
      Cryptopals.FaultOracle.coefficient 1 known := by
  have stepEq :
      (fun (value : Nat) (bit : Bool) => (value <<< 1) ||| bit.toNat) =
      (fun (value : Nat) (bit : Bool) =>
        2 * value + if bit then 1 else 0) := by
    funext value bit
    exact host_shift_or_bit value bit
  simp [hostPrefixValue, Cryptopals.FaultOracle.coefficient, stepEq]

theorem host_prefix_shift (known : List Bool) (remaining : Nat) :
    hostPrefixValue (true :: known) <<< remaining =
      Cryptopals.FaultOracle.coefficient 1 known * 2 ^ remaining := by
  rw [host_prefix_matches_fault_coefficient, Nat.shiftLeft_eq]

private theorem fold_shift_or_start (bits : List Bool) (start : Nat) :
    bits.foldl (fun value bit => (value <<< 1) ||| bit.toNat) start =
      start * 2 ^ bits.length + hostPrefixValue bits := by
  induction bits generalizing start with
  | nil => simp [hostPrefixValue]
  | cons bit rest ih =>
      let step : Nat → Bool → Nat :=
        fun value bit => (value <<< 1) ||| bit.toNat
      have head : step start bit = 2 * start + bit.toNat := by
        cases bit with
        | false => simpa [step] using host_shift_or_bit start false
        | true => simpa [step] using host_shift_or_bit start true
      have zeroHead : step 0 bit = bit.toNat := by
        cases bit <;> simp [step, host_shift_or_bit]
      have tail := ih (step start bit)
      have zeroTail := ih (step 0 bit)
      simp only [List.foldl_cons, List.length_cons] at tail zeroTail ⊢
      change (bit :: rest).foldl step start =
        start * 2 ^ (rest.length + 1) + hostPrefixValue (bit :: rest)
      change rest.foldl step (step start bit) =
        start * 2 ^ (rest.length + 1) + rest.foldl step (step 0 bit)
      rw [tail, zeroTail, head, zeroHead, pow_succ]
      ring

theorem host_prefix_append (known suffix : List Bool) :
    hostPrefixValue (known ++ suffix) =
      hostPrefixValue known * 2 ^ suffix.length +
        hostPrefixValue suffix := by
  simp only [hostPrefixValue, List.foldl_append]
  exact fold_shift_or_start suffix _

theorem host_prefix_value_bound (bits : List Bool) :
    hostPrefixValue bits < 2 ^ bits.length := by
  induction bits with
  | nil => simp [hostPrefixValue]
  | cons bit rest ih =>
      have split := host_prefix_append [bit] rest
      simp only [List.singleton_append] at split
      have single : hostPrefixValue [bit] = bit.toNat := by
        cases bit <;> decide
      rw [split, single, List.length_cons, pow_succ]
      cases bit <;> simp at * <;> omega

theorem host_prefix_interval (known suffix : List Bool) :
    let fixed := hostPrefixValue known <<< suffix.length
    fixed ≤ hostPrefixValue (known ++ suffix) ∧
      hostPrefixValue (known ++ suffix) < fixed + 2 ^ suffix.length := by
  have split := host_prefix_append known suffix
  have bound := host_prefix_value_bound suffix
  simp only [Nat.shiftLeft_eq]
  omega

/-- A returned multi-stage scan contains the actual bits even when it stops
    before the scheduled number of stages. This needs no point-existence or
    hazard assumption: exhaustion is handled by the offline branch. -/
theorem indexed_recover_sound {G : Type}
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (target stage) observe x =
        some bit → bit = actual stage)
    (limit steps stage cursor : Nat) (bits : List Bool)
    (finalCursor : Nat)
    (result : Cryptopals.FaultOracle.indexedRecover point target observe
      limit steps stage cursor = some (bits, finalCursor)) :
    bits = Cryptopals.FaultOracle.expectedBits actual steps stage := by
  induction steps generalizing stage cursor bits finalCursor with
  | zero =>
      simp only [Cryptopals.FaultOracle.indexedRecover,
        Cryptopals.FaultOracle.expectedBits, Option.some.injEq,
        Prod.mk.injEq] at result ⊢
      exact result.1.symm
  | succ remaining ih =>
      cases scan : Cryptopals.FaultOracle.indexedScan point (target stage)
          observe (limit + 1 - cursor) cursor with
      | none => simp [Cryptopals.FaultOracle.indexedRecover, scan] at result
      | some pair =>
          obtain ⟨found, nextCursor⟩ := pair
          cases rest : Cryptopals.FaultOracle.indexedRecover point target
              observe limit remaining (stage + 1) nextCursor with
          | none =>
              simp [Cryptopals.FaultOracle.indexedRecover, scan, rest] at result
          | some pair =>
              obtain ⟨restBits, restCursor⟩ := pair
              simp only [Cryptopals.FaultOracle.indexedRecover, scan, rest,
                Option.some.injEq, Prod.mk.injEq] at result
              rcases result with ⟨rfl, rfl⟩
              have first := Cryptopals.FaultOracle.indexed_scan_sound point
                (target stage) observe (actual stage)
                (valid stage) (limit + 1 - cursor) cursor found nextCursor scan
              have tail := ih (stage + 1) nextCursor restBits restCursor rest
              simp [Cryptopals.FaultOracle.expectedBits, first, tail]

/-- Unlike the older all-or-nothing scanner, this returns the bits learned
    before the shared point cursor exhausts, matching the two host attacks. -/
def recoverUntilExhaustion {G : Type}
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (limit : Nat) :
    Nat → Nat → Nat → List Bool × Nat
  | 0, _, cursor => ([], cursor)
  | remaining + 1, stage, cursor =>
      match Cryptopals.FaultOracle.indexedScan point (target stage) observe
          (limit + 1 - cursor) cursor with
      | none => ([], limit + 1)
      | some (bit, nextCursor) =>
          let (bits, finalCursor) := recoverUntilExhaustion point target
            observe limit remaining (stage + 1) nextCursor
          (bit :: bits, finalCursor)

theorem recovered_prefix_sound {G : Type}
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (target stage) observe x =
        some bit → bit = actual stage)
    (limit steps stage cursor : Nat) :
    ∃ rest : List Bool,
      Cryptopals.FaultOracle.expectedBits actual steps stage =
        (recoverUntilExhaustion point target observe limit steps stage cursor).1 ++
          rest := by
  induction steps generalizing stage cursor with
  | zero =>
      exact ⟨[], rfl⟩
  | succ remaining ih =>
      cases scan : Cryptopals.FaultOracle.indexedScan point (target stage)
          observe (limit + 1 - cursor) cursor with
      | none =>
          exact ⟨Cryptopals.FaultOracle.expectedBits actual
            (remaining + 1) stage, by
              simp [recoverUntilExhaustion, scan]⟩
      | some pair =>
          obtain ⟨found, nextCursor⟩ := pair
          obtain ⟨rest, tail⟩ := ih (stage + 1) nextCursor
          have first := Cryptopals.FaultOracle.indexed_scan_sound point
            (target stage) observe (actual stage) (valid stage)
            (limit + 1 - cursor) cursor found nextCursor scan
          refine ⟨rest, ?_⟩
          simp only [Cryptopals.FaultOracle.expectedBits,
            recoverUntilExhaustion, scan, first]
          simpa only [List.cons_append] using congrArg (List.cons (actual stage)) tail

private theorem expected_bits_length (actual : Nat → Bool)
    (steps stage : Nat) :
    (Cryptopals.FaultOracle.expectedBits actual steps stage).length = steps := by
  induction steps generalizing stage with
  | zero => rfl
  | succ remaining ih =>
      simp [Cryptopals.FaultOracle.expectedBits, ih]

theorem known_prefix_suffix_recovers {G : Type*} [AddCommGroup G]
    [DecidableEq G] (base : G) (order secret knownPrefix remaining suffix : Nat)
    (exactOrder : addOrderOf base = order)
    (canonical : secret < order)
    (split : secret = knownPrefix * 2 ^ remaining + suffix)
    (suffixBound : suffix < 2 ^ remaining) :
    let fixed := knownPrefix * 2 ^ remaining
    let upper := min (2 ^ remaining - 1) (order - 1 - fixed)
    IncrementalBabyTable.hostBoundedAdditiveLog base
      (secret • base - fixed • base) upper = some suffix := by
  dsimp only
  let fixed := knownPrefix * 2 ^ remaining
  let upper := min (2 ^ remaining - 1) (order - 1 - fixed)
  have suffixWithin : suffix ≤ upper := by
    dsimp [upper]
    have first : suffix ≤ 2 ^ remaining - 1 := by omega
    have second : suffix ≤ order - 1 - fixed := by
      dsimp [fixed]
      omega
    exact le_min first second
  have targetValue : secret • base - fixed • base = suffix • base := by
    rw [split]
    dsimp [fixed]
    rw [add_nsmul]
    abel
  have upperBelowOrder : upper < order := by
    dsimp [upper]
    omega
  have groupOrder : upper < orderOf (Multiplicative.ofAdd base) := by
    simpa [orderOf_ofAdd_eq_addOrderOf, exactOrder] using upperBelowOrder
  exact IncrementalBabyTable.host_bounded_additive_log_recovers_exponent
    base (secret • base - fixed • base) suffix upper
    suffixWithin targetValue groupOrder

theorem host_known_prefix_offline_exact (known : List Bool)
    (remaining secret : Nat)
    (canonical : secret < Cryptopals.ConcreteCurve.challenge60Order)
    (prefixInterval :
      let fixed := hostPrefixValue (true :: known) <<< remaining
      fixed ≤ secret ∧ secret < fixed + 2 ^ remaining) :
    let fixed := hostPrefixValue (true :: known) <<< remaining
    let upper := min (2 ^ remaining - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
    IncrementalBabyTable.hostBoundedAdditiveLog
      Cryptopals.ConcreteCurve.challenge60BasePoint
      (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
        fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
      upper = some (secret - fixed) := by
  dsimp only at prefixInterval ⊢
  let knownPrefix := hostPrefixValue (true :: known)
  let fixed := knownPrefix <<< remaining
  have interval : fixed ≤ secret ∧ secret < fixed + 2 ^ remaining := by
    simpa only [fixed, knownPrefix] using prefixInterval
  have shift : fixed = knownPrefix * 2 ^ remaining := by
    dsimp [fixed]
    exact Nat.shiftLeft_eq _ _
  have split : secret = knownPrefix * 2 ^ remaining + (secret - fixed) := by
    rw [← shift]
    omega
  have suffixBound : secret - fixed < 2 ^ remaining := by omega
  have result := known_prefix_suffix_recovers
    Cryptopals.ConcreteCurve.challenge60BasePoint
    Cryptopals.ConcreteCurve.challenge60Order secret knownPrefix remaining
    (secret - fixed)
    Cryptopals.ConcreteCurve.challenge60_base_exact_order
    canonical split suffixBound
  simpa only [← shift, knownPrefix, fixed] using result

/-- The scanner's sound output supplies the numeric interval consumed by
    offline completion. The only representation premise is that the secret's
    full MSB-first bit list encodes the scalar given to the victim. -/
theorem scanned_prefix_offline_exact {G : Type}
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (target stage) observe x =
        some bit → bit = actual stage)
    (limit steps stage cursor finalCursor : Nat)
    (known suffix : List Bool) (secret : Nat)
    (result : Cryptopals.FaultOracle.indexedRecover point target observe
      limit steps stage cursor = some (known, finalCursor))
    (encoded : secret = hostPrefixValue
      ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++
        suffix))
    (canonical : secret < Cryptopals.ConcreteCurve.challenge60Order) :
    let fixed := hostPrefixValue (true :: known) <<< suffix.length
    let upper := min (2 ^ suffix.length - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
    IncrementalBabyTable.hostBoundedAdditiveLog
      Cryptopals.ConcreteCurve.challenge60BasePoint
      (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
        fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
      upper = some (secret - fixed) := by
  have sound := indexed_recover_sound point target observe actual valid
    limit steps stage cursor known finalCursor result
  subst known
  have interval := host_prefix_interval
    (true :: Cryptopals.FaultOracle.expectedBits actual steps stage) suffix
  rw [← encoded] at interval
  exact host_known_prefix_offline_exact
    (Cryptopals.FaultOracle.expectedBits actual steps stage)
    suffix.length secret canonical interval

/-- For any 32-bit secret and any deterministic point/fault schedule whose
    accepted responses are sound, the retained prefix plus the remaining
    suffix fit the configured offline width. A point witness is unnecessary:
    the scanner either advances or hands its prefix to bounded BSGS. -/
theorem partial_scan_32bit_offline_total {G : Type}
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (target stage) observe x =
        some bit → bit = actual stage)
    (limit steps stage cursor : Nat) (tail : List Bool)
    (length32 : steps + tail.length = 31)
    (secret : Nat)
    (encoded : secret = hostPrefixValue
      ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++ tail)) :
    let learned := (recoverUntilExhaustion point target observe
      limit steps stage cursor).1
    ∃ unknown : List Bool,
      unknown.length ≤ 31 ∧
      secret = hostPrefixValue ((true :: learned) ++ unknown) ∧
      (let fixed := hostPrefixValue (true :: learned) <<< unknown.length
       let upper := min (2 ^ unknown.length - 1)
         (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
       IncrementalBabyTable.hostBoundedAdditiveLog
         Cryptopals.ConcreteCurve.challenge60BasePoint
         (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
           fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
         upper = some (secret - fixed)) := by
  obtain ⟨rest, sound⟩ := recovered_prefix_sound point target observe actual
    valid limit steps stage cursor
  let learned := (recoverUntilExhaustion point target observe
    limit steps stage cursor).1
  let unknown := rest ++ tail
  have encodedLearned :
      secret = hostPrefixValue ((true :: learned) ++ unknown) := by
    rw [sound] at encoded
    simpa only [learned, unknown, List.cons_append,
      List.append_assoc] using encoded
  have expectedLength := expected_bits_length actual steps stage
  have recoveredLength := congrArg List.length sound
  have unknownWidth : unknown.length ≤ 31 := by
    simp only [List.length_append, unknown]
    simp only [List.length_append] at recoveredLength
    omega
  have scalarBound := host_prefix_value_bound
    ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++ tail)
  have canonical : secret < Cryptopals.ConcreteCurve.challenge60Order := by
    rw [← encoded] at scalarBound
    simp only [List.length_append, List.length_cons,
      expectedLength] at scalarBound
    have orderBound : 2 ^ 32 < Cryptopals.ConcreteCurve.challenge60Order := by
      decide
    have len : steps + 1 + tail.length = 32 := by omega
    rw [len] at scalarBound
    omega
  have interval := host_prefix_interval (true :: learned) unknown
  rw [← encodedLearned] at interval
  refine ⟨unknown, unknownWidth, encodedLearned, ?_⟩
  exact host_known_prefix_offline_exact learned unknown.length secret
    canonical interval

/-- Every canonical 32-bit scalar on the published prime-order base is
    recovered if the fault search exhausts before learning a single suffix
    bit. A later sound prefix only shrinks this already covered interval. -/
theorem published_32bit_offline_total (secret : Nat)
    (thirtyTwoBits : 2 ^ 31 ≤ secret ∧ secret < 2 ^ 32) :
    IncrementalBabyTable.hostBoundedAdditiveLog
      Cryptopals.ConcreteCurve.challenge60BasePoint
      (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
        (2 ^ 31) • Cryptopals.ConcreteCurve.challenge60BasePoint)
      (2 ^ 31 - 1) = some (secret - 2 ^ 31) := by
  have canonical : secret < Cryptopals.ConcreteCurve.challenge60Order := by
    have numeric : 2 ^ 32 < Cryptopals.ConcreteCurve.challenge60Order := by decide
    omega
  have split : secret = 1 * 2 ^ 31 + (secret - 2 ^ 31) := by omega
  have suffixBound : secret - 2 ^ 31 < 2 ^ 31 := by omega
  have result := known_prefix_suffix_recovers
    Cryptopals.ConcreteCurve.challenge60BasePoint
    Cryptopals.ConcreteCurve.challenge60Order secret 1 31
    (secret - 2 ^ 31)
    Cryptopals.ConcreteCurve.challenge60_base_exact_order
    canonical split suffixBound
  have upper : min (2 ^ 31 - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - 1 * 2 ^ 31) =
        2 ^ 31 - 1 := by decide
  simp only [one_mul] at result upper
  rw [upper] at result
  exact result

theorem published_offline_baby_table_width :
    Nat.sqrt (2 ^ 31 - 1) + 1 = 46341 := by
  have root : 46340 = Nat.sqrt (2 ^ 31 - 1) :=
    Nat.eq_sqrt.mpr (by norm_num)
  omega

theorem published_offline_baby_table_bounded :
    Nat.sqrt (2 ^ 31 - 1) + 1 ≤ 65536 := by
  rw [published_offline_baby_table_width]
  decide

end Cryptopals.Fault66OfflineCompletion
