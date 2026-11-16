import Fault66MaskedArray
import Fault66HostTable

set_option autoImplicit false

/-! The masked array implementations of Challenge 66's offline fallback,
specialized to the certified large prime-order base point.  The attack may
exhaust its deterministic fault-point scan; a sound learned prefix plus the
public point still determines every canonical 32-bit scalar. -/
namespace Cryptopals.Fault66ConcreteMaskedCompletion

open Cryptopals.Fault66MaskedArray
open Cryptopals.Fault66ArrayTable
open Cryptopals.Fault66ProbeWalk
open Cryptopals.ConcreteCurve

theorem masked_additive_array_recovers {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (bits : Nat) (hash : Multiplicative G → Nat)
    (base target : G) (exponent upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (within : exponent ≤ upper) (targetValue : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    maskedArrayBoundedLog bits hash (Multiplicative.ofAdd base)
      (Multiplicative.ofAdd target) upper = some exponent := by
  rw [masked_array_bounded_eq, array_bounded_eq_probe
    (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits)))
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper]
  exact probe_bounded_additive_recovers_exponent (2 ^ bits)
    (fun item => (hash item : ZMod (2 ^ bits)))
    base target exponent upper fits within targetValue orderBound

theorem masked_additive_split_recovers {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (bits : Nat) (hash : Multiplicative G → Nat)
    (base target : G) (exponent upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (within : exponent ≤ upper) (targetValue : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    maskedSplitBoundedLog bits hash (Multiplicative.ofAdd base)
      (Multiplicative.ofAdd target) upper = some exponent := by
  rw [masked_split_bounded_eq, split_bounded_eq_probe
    (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits)))
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper]
  exact probe_bounded_additive_recovers_exponent (2 ^ bits)
    (fun item => (hash item : ZMod (2 ^ bits)))
    base target exponent upper fits within targetValue orderBound

private theorem configured_bounds (known : List Bool)
    (remaining secret : Nat) (remainingWidth : remaining ≤ 32)
    (canonical : secret < challenge60Order)
    (prefixInterval :
      let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        (true :: known) <<< remaining
      fixed ≤ secret ∧ secret < fixed + 2 ^ remaining) :
    let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      (true :: known) <<< remaining
    let upper := min (2 ^ remaining - 1)
      (challenge60Order - 1 - fixed)
    secret - fixed ≤ upper ∧
    upper < addOrderOf challenge60BasePoint ∧
    2 * (Nat.sqrt upper + 1) ≤ 2 ^ 17 := by
  dsimp only at prefixInterval ⊢
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  let upper := min (2 ^ remaining - 1)
    (challenge60Order - 1 - fixed)
  have within : secret - fixed ≤ upper := by
    dsimp [upper]
    apply le_min
    · omega
    · omega
  have below : upper < challenge60Order := by
    have second : challenge60Order - 1 - fixed < challenge60Order := by
      exact lt_of_le_of_lt (Nat.sub_le _ _)
        (show challenge60Order - 1 < challenge60Order by decide)
    exact lt_of_le_of_lt (Nat.min_le_right _ _) second
  have orderBound : upper < addOrderOf challenge60BasePoint := by
    simpa [challenge60_base_exact_order] using below
  have powerBound : 2 ^ remaining ≤ 2 ^ 32 :=
    Nat.pow_le_pow_right (by decide) remainingWidth
  have upperBound : upper ≤ 2 ^ 32 - 1 := by
    dsimp [upper]
    omega
  have fits := le_trans (Nat.le_nextPowerOfTwo
    (2 * (Nat.sqrt upper + 1)))
    (at_most_32_bit_suffix_capacity upper upperBound)
  exact ⟨within, orderBound, by norm_num at fits ⊢; exact fits⟩

theorem known_prefix_masked_array_exact
    (hash : Multiplicative ((curve 11279326).Point) → Nat)
    (known : List Bool) (remaining secret : Nat)
    (remainingWidth : remaining ≤ 32)
    (canonical : secret < challenge60Order)
    (prefixInterval :
      let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        (true :: known) <<< remaining
      fixed ≤ secret ∧ secret < fixed + 2 ^ remaining) :
    let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      (true :: known) <<< remaining
    let upper := min (2 ^ remaining - 1)
      (challenge60Order - 1 - fixed)
    maskedArrayBoundedLog 17 hash
      (Multiplicative.ofAdd challenge60BasePoint)
      (Multiplicative.ofAdd
        (secret • challenge60BasePoint - fixed • challenge60BasePoint))
      upper = some (secret - fixed) := by
  dsimp only at prefixInterval ⊢
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  let upper := min (2 ^ remaining - 1)
    (challenge60Order - 1 - fixed)
  obtain ⟨within, orderBound, fits⟩ :=
    configured_bounds known remaining secret remainingWidth canonical
      prefixInterval
  have secretSum : secret = fixed + (secret - fixed) := by omega
  have targetValue :
      secret • challenge60BasePoint - fixed • challenge60BasePoint =
        (secret - fixed) • challenge60BasePoint := by
    nth_rewrite 1 [secretSum]
    rw [add_nsmul]
    abel
  exact masked_additive_array_recovers 17 hash
    challenge60BasePoint
    (secret • challenge60BasePoint - fixed • challenge60BasePoint)
    (secret - fixed) upper fits within targetValue orderBound

theorem known_prefix_masked_split_exact
    (hash : Multiplicative ((curve 11279326).Point) → Nat)
    (known : List Bool) (remaining secret : Nat)
    (remainingWidth : remaining ≤ 32)
    (canonical : secret < challenge60Order)
    (prefixInterval :
      let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        (true :: known) <<< remaining
      fixed ≤ secret ∧ secret < fixed + 2 ^ remaining) :
    let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      (true :: known) <<< remaining
    let upper := min (2 ^ remaining - 1)
      (challenge60Order - 1 - fixed)
    maskedSplitBoundedLog 17 hash
      (Multiplicative.ofAdd challenge60BasePoint)
      (Multiplicative.ofAdd
        (secret • challenge60BasePoint - fixed • challenge60BasePoint))
      upper = some (secret - fixed) := by
  dsimp only at prefixInterval ⊢
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  let upper := min (2 ^ remaining - 1)
    (challenge60Order - 1 - fixed)
  obtain ⟨within, orderBound, fits⟩ :=
    configured_bounds known remaining secret remainingWidth canonical
      prefixInterval
  have secretSum : secret = fixed + (secret - fixed) := by omega
  have targetValue :
      secret • challenge60BasePoint - fixed • challenge60BasePoint =
        (secret - fixed) • challenge60BasePoint := by
    nth_rewrite 1 [secretSum]
    rw [add_nsmul]
    abel
  exact masked_additive_split_recovers 17 hash
    challenge60BasePoint
    (secret • challenge60BasePoint - fixed • challenge60BasePoint)
    (secret - fixed) upper fits within targetValue orderBound

def completeMaskedArray
    (hash : Multiplicative ((curve 11279326).Point) → Nat)
    (known : List Bool) (remaining : Nat)
    (publicPoint : (curve 11279326).Point) : Option Nat :=
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  let upper := min (2 ^ remaining - 1)
    (challenge60Order - 1 - fixed)
  (maskedArrayBoundedLog 17 hash
    (Multiplicative.ofAdd challenge60BasePoint)
    (Multiplicative.ofAdd
      (publicPoint - fixed • challenge60BasePoint)) upper).map (fixed + ·)

def completeMaskedSplit
    (hash : Multiplicative ((curve 11279326).Point) → Nat)
    (known : List Bool) (remaining : Nat)
    (publicPoint : (curve 11279326).Point) : Option Nat :=
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  let upper := min (2 ^ remaining - 1)
    (challenge60Order - 1 - fixed)
  (maskedSplitBoundedLog 17 hash
    (Multiplicative.ofAdd challenge60BasePoint)
    (Multiplicative.ofAdd
      (publicPoint - fixed • challenge60BasePoint)) upper).map (fixed + ·)

theorem complete_masked_array_exact
    (hash : Multiplicative ((curve 11279326).Point) → Nat)
    (known : List Bool) (remaining secret : Nat)
    (publicPoint : (curve 11279326).Point)
    (remainingWidth : remaining ≤ 32)
    (canonical : secret < challenge60Order)
    (publicValue : publicPoint = secret • challenge60BasePoint)
    (prefixInterval :
      let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        (true :: known) <<< remaining
      fixed ≤ secret ∧ secret < fixed + 2 ^ remaining) :
    completeMaskedArray hash known remaining publicPoint = some secret := by
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  have recovered := known_prefix_masked_array_exact hash known remaining
    secret remainingWidth canonical prefixInterval
  have fixedBelow : fixed ≤ secret := prefixInterval.1
  rw [publicValue]
  unfold completeMaskedArray
  dsimp only at recovered ⊢
  rw [recovered]
  simp only [Option.map_some, Option.some.injEq]
  omega

theorem complete_masked_split_exact
    (hash : Multiplicative ((curve 11279326).Point) → Nat)
    (known : List Bool) (remaining secret : Nat)
    (publicPoint : (curve 11279326).Point)
    (remainingWidth : remaining ≤ 32)
    (canonical : secret < challenge60Order)
    (publicValue : publicPoint = secret • challenge60BasePoint)
    (prefixInterval :
      let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        (true :: known) <<< remaining
      fixed ≤ secret ∧ secret < fixed + 2 ^ remaining) :
    completeMaskedSplit hash known remaining publicPoint = some secret := by
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  have recovered := known_prefix_masked_split_exact hash known remaining
    secret remainingWidth canonical prefixInterval
  have fixedBelow : fixed ≤ secret := prefixInterval.1
  rw [publicValue]
  unfold completeMaskedSplit
  dsimp only at recovered ⊢
  rw [recovered]
  simp only [Option.map_some, Option.some.injEq]
  omega

private theorem expected_bits_length (actual : Nat → Bool)
    (steps stage : Nat) :
    (Cryptopals.FaultOracle.expectedBits actual steps stage).length = steps := by
  induction steps generalizing stage with
  | zero => rfl
  | succ remaining ih =>
      simp [Cryptopals.FaultOracle.expectedBits, ih]

/-- The point scan may stop at any stage. Its retained sound prefix, followed
by the two concrete masked-array fallbacks, still recovers the exact 32-bit
scalar. No fault-point existence or SHA output-distribution premise is used. -/
theorem partial_scan_masked_completion_total {G : Type}
    (point : Nat → Option G)
    (scanTarget : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (scanTarget stage) observe x =
        some bit → bit = actual stage)
    (limit steps stage cursor : Nat) (tail : List Bool)
    (length32 : steps + tail.length = 31)
    (secret : Nat)
    (encoded : secret = Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++
        tail))
    (arrayHash splitHash : Multiplicative ((curve 11279326).Point) → Nat) :
    let learned :=
      (Cryptopals.Fault66OfflineCompletion.recoverUntilExhaustion
        point scanTarget observe limit steps stage cursor).1
    ∃ unknown : List Bool,
      unknown.length ≤ 31 ∧
      secret = Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        ((true :: learned) ++ unknown) ∧
      completeMaskedArray arrayHash learned unknown.length
        (secret • challenge60BasePoint) = some secret ∧
      completeMaskedSplit splitHash learned unknown.length
        (secret • challenge60BasePoint) = some secret := by
  obtain ⟨unknown, unknownWidth, encodedLearned, _⟩ :=
    Cryptopals.Fault66OfflineCompletion.partial_scan_32bit_offline_total
      point scanTarget observe actual valid limit steps stage cursor tail
      length32 secret encoded
  let learned :=
    (Cryptopals.Fault66OfflineCompletion.recoverUntilExhaustion
      point scanTarget observe limit steps stage cursor).1
  have fullLength :
      ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++
        tail).length = 32 := by
    simp [expected_bits_length]
    omega
  have scalarBound := Cryptopals.Fault66OfflineCompletion.host_prefix_value_bound
    ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++ tail)
  rw [← encoded, fullLength] at scalarBound
  have canonical : secret < challenge60Order :=
    lt_trans scalarBound (by decide)
  have interval := Cryptopals.Fault66OfflineCompletion.host_prefix_interval
    (true :: learned) unknown
  rw [← encodedLearned] at interval
  refine ⟨unknown, unknownWidth, encodedLearned, ?_, ?_⟩
  · exact complete_masked_array_exact arrayHash learned unknown.length
      secret (secret • challenge60BasePoint)
      (by omega) canonical rfl interval
  · exact complete_masked_split_exact splitHash learned unknown.length
      secret (secret • challenge60BasePoint)
      (by omega) canonical rfl interval

end Cryptopals.Fault66ConcreteMaskedCompletion
