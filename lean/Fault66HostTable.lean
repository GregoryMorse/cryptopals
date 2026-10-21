import ConcreteChallenge60Base
import Fault66OfflineCompletion
import IncrementalBabyTable
import Mathlib.Tactic

set_option autoImplicit false

/-! Challenge 66's Python and C# bounded-log loops build every baby entry and
then scan the giant steps. The older shared host model can stop at a repeated
baby point. Below the base point's order, a repeat is impossible, so the exact
full-table model and that host model coincide. -/
namespace Cryptopals.Fault66HostTable

open Cryptopals.IncrementalBabyTable

theorem no_repeat_below_order {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (width : Nat) (within : width <= orderOf base) :
    firstRepeat base width = none := by
  cases found : firstRepeat base width with
  | none => rfl
  | some later =>
      obtain ⟨laterWithin, earlier, earlierWithin, repeated⟩ :=
        first_repeat_sound base width later found
      have earlierOrder : earlier < orderOf base := by omega
      have laterOrder : later < orderOf base := by omega
      have equal : earlier = later :=
        pow_injOn_Iio_orderOf earlierOrder laterOrder repeated
      omega

theorem full_table_eq_host_below_order {G : Type*}
    [CommGroup G] [DecidableEq G] (base target : G) (upper : Nat)
    (within : upper < orderOf base) :
    tableBoundedLog base target upper = hostBoundedLog base target upper := by
  have widthWithin : Nat.sqrt upper + 1 <= orderOf base := by
    have rootWithin := Nat.sqrt_le_self upper
    omega
  have noRepeat := no_repeat_below_order base (Nat.sqrt upper + 1) widthWithin
  simp [hostBoundedLog, noRepeat]

def fullTableAdditiveLog {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  tableBoundedLog (Multiplicative.ofAdd base)
    (Multiplicative.ofAdd target) upper

theorem full_table_additive_eq_host_below_order {G : Type*}
    [AddCommGroup G] [DecidableEq G] (base target : G) (upper : Nat)
    (within : upper < addOrderOf base) :
    fullTableAdditiveLog base target upper =
      hostBoundedAdditiveLog base target upper := by
  unfold fullTableAdditiveLog hostBoundedAdditiveLog
  rw [walk_host_eq_scan]
  exact full_table_eq_host_below_order
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper
    (by simpa [orderOf_ofAdd_eq_addOrderOf] using within)

theorem full_table_additive_sound {G : Type*}
    [AddCommGroup G] [DecidableEq G] (base target : G)
    (upper candidate : Nat) (orderBound : upper < addOrderOf base)
    (found : fullTableAdditiveLog base target upper = some candidate) :
    candidate <= upper ∧ candidate • base = target := by
  rw [full_table_additive_eq_host_below_order base target upper orderBound] at found
  exact host_bounded_additive_log_sound base target upper candidate found

theorem full_table_additive_recovers_exponent {G : Type*}
    [AddCommGroup G] [DecidableEq G] (base target : G)
    (exponent upper : Nat) (within : exponent <= upper)
    (targetValue : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    fullTableAdditiveLog base target upper = some exponent := by
  rw [full_table_additive_eq_host_below_order base target upper orderBound]
  exact host_bounded_additive_log_recovers_exponent
    base target exponent upper within targetValue
    (by simpa [orderOf_ofAdd_eq_addOrderOf] using orderBound)

theorem challenge_base_full_table_eq_host
    (target : (Cryptopals.ConcreteCurve.curve 11279326).Point)
    (upper : Nat)
    (within : upper < Cryptopals.ConcreteCurve.challenge60Order) :
    fullTableAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
      target upper =
      hostBoundedAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
        target upper := by
  exact full_table_additive_eq_host_below_order _ _ upper
    (by simpa [Cryptopals.ConcreteCurve.challenge60_base_exact_order]
        using within)

theorem challenge_base_full_table_recovers
    (target : (Cryptopals.ConcreteCurve.curve 11279326).Point)
    (exponent upper : Nat) (within : exponent <= upper)
    (targetValue : target =
      exponent • Cryptopals.ConcreteCurve.challenge60BasePoint)
    (orderBound : upper < Cryptopals.ConcreteCurve.challenge60Order) :
    fullTableAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
      target upper = some exponent := by
  exact full_table_additive_recovers_exponent _ _ exponent upper
    within targetValue
    (by simpa [Cryptopals.ConcreteCurve.challenge60_base_exact_order]
        using orderBound)

/-- The full-table model of the host loop recovers the exact remaining scalar
    after any sound known MSB prefix, using the canonical challenge base. -/
theorem known_prefix_full_table_exact (known : List Bool)
    (remaining secret : Nat)
    (canonical : secret < Cryptopals.ConcreteCurve.challenge60Order)
    (prefixInterval :
      let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
        (true :: known) <<< remaining
      fixed <= secret ∧ secret < fixed + 2 ^ remaining) :
    let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      (true :: known) <<< remaining
    let upper := min (2 ^ remaining - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
    fullTableAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
      (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
        fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
      upper = some (secret - fixed) := by
  dsimp only at prefixInterval ⊢
  let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
    (true :: known) <<< remaining
  let upper := min (2 ^ remaining - 1)
    (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
  have upperOrder : upper < Cryptopals.ConcreteCurve.challenge60Order := by
    have upperLe : upper <=
        Cryptopals.ConcreteCurve.challenge60Order - 1 :=
      le_trans (Nat.min_le_right _ _) (Nat.sub_le _ _)
    have positive : 0 < Cryptopals.ConcreteCurve.challenge60Order := by decide
    omega
  change fullTableAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
    (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
      fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
    upper = some (secret - fixed)
  rw [challenge_base_full_table_eq_host _ upper upperOrder]
  exact Cryptopals.Fault66OfflineCompletion.host_known_prefix_offline_exact
    known remaining secret canonical prefixInterval

theorem scanned_prefix_full_table_exact {G : Type}
    (point : Nat -> Option G) (target : Nat -> G -> Option Bool)
    (observe : G -> Bool) (actual : Nat -> Bool)
    (valid : forall stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (target stage) observe x =
        some bit -> bit = actual stage)
    (limit steps stage cursor finalCursor : Nat)
    (known suffix : List Bool) (secret : Nat)
    (result : Cryptopals.FaultOracle.indexedRecover point target observe
      limit steps stage cursor = some (known, finalCursor))
    (encoded : secret = Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++
        suffix))
    (canonical : secret < Cryptopals.ConcreteCurve.challenge60Order) :
    let fixed := Cryptopals.Fault66OfflineCompletion.hostPrefixValue
      (true :: known) <<< suffix.length
    let upper := min (2 ^ suffix.length - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
    fullTableAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
      (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
        fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
      upper = some (secret - fixed) := by
  have sound := Cryptopals.Fault66OfflineCompletion.indexed_recover_sound
    point target observe actual valid limit steps stage cursor known
    finalCursor result
  subst known
  have interval := Cryptopals.Fault66OfflineCompletion.host_prefix_interval
    (true :: Cryptopals.FaultOracle.expectedBits actual steps stage) suffix
  rw [← encoded] at interval
  exact known_prefix_full_table_exact
    (Cryptopals.FaultOracle.expectedBits actual steps stage)
    suffix.length secret canonical interval

end Cryptopals.Fault66HostTable
