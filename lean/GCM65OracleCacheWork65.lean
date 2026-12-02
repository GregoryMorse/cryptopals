import GCM65LowbitWork65
import GCM64ShiftScan
import GCM64OptimizedController

set_option autoImplicit false

/-! A conservative fixed-width manual cost for the Challenge 65 cached
Boolean oracle. The hosts retain their efficient dictionary implementations;
this bounds a 256-entry linear reference cache and overcharges every query as
if it missed. Dictionary internals are not part of this mathematical route. -/
namespace Cryptopals.GCM65OracleCacheWork65

open Cryptopals.GCM65LowbitWork65
open Cryptopals.GCM64ShiftScan

def cacheInsert {α : Type} (cache : List α) (entry : α) : List α :=
  if cache.length < 256 then entry :: cache else [entry]

theorem cache_insert_bounded {α : Type} (cache : List α) (entry : α) :
    (cacheInsert cache entry).length ≤ 256 := by
  by_cases room : cache.length < 256
  · simp [cacheInsert, room]
  · simp [cacheInsert, room]

theorem cache_fold_bounded {α : Type} (entries cache : List α)
    (initial : cache.length ≤ 256) :
    (entries.foldl cacheInsert cache).length ≤ 256 := by
  induction entries generalizing cache with
  | nil => simpa using initial
  | cons entry rest ih =>
      simp only [List.foldl_cons]
      exact ih _ (cache_insert_bounded cache entry)

theorem csharp_shift_exhausted (delta : BitVec 2176) :
    remainingAfter delta 2176 = 0 :=
  remainingAfter_width_zero delta

/-- One manual cache lookup and one possible clear/copy scan at 256 keys,
three selector-width actions, and two 128-bit effect/answer actions. -/
def sharedQueryBitUnits : Nat := 2 * 256 * 2176 + 3 * 2176 + 256

/-- Low-bit isolation, index scan, selected-effect XOR, and mask clearing. -/
def pythonDeltaStepBitUnits : Nat := 4 * 2176 + 128

/-- A full-width right shift and optional 128-bit effect XOR. -/
def csharpDeltaStepBitUnits : Nat := 2176 + 128

theorem source_step_charges :
    sharedQueryBitUnits = 1120896 ∧
      pythonDeltaStepBitUnits = 8832 ∧
      csharpDeltaStepBitUnits = 2304 := by
  decide

/-- The victim precomputes 2,176 linear effects, each with 128 rows and
128 input coordinates. Eight 128-bit primitive allowances per coordinate
and one 128-bit output-pack allowance per row cover the manual route. -/
def initialEffectBitUnits : Nat :=
  2176 * 128 * (128 * 8 * 128 + 128)

theorem initial_effect_bit_units_exact :
    initialEffectBitUnits = 36542873600 := by
  decide

def pythonOracleBitUnits (deltas : List (BitVec 2176)) : Nat :=
  deltas.length * sharedQueryBitUnits +
    deltaVisits deltas * pythonDeltaStepBitUnits

/-- Every C# cache miss scans at most 2,176 positions by
`csharp_shift_exhausted`. Charging all positions on every query also covers
every possible cache hit or earlier zero remainder. -/
def csharpOracleBitUnits (deltas : List (BitVec 2176)) : Nat :=
  deltas.length * (sharedQueryBitUnits +
    2176 * csharpDeltaStepBitUnits)

theorem python_oracle_bit_cap (deltas : List (BitVec 2176))
    (queries : deltas.length ≤ 16646018) :
    pythonOracleBitUnits deltas ≤ 338568819995904 := by
  have visits := fallback_delta_visits_cap deltas queries
  simp only [pythonOracleBitUnits, sharedQueryBitUnits,
    pythonDeltaStepBitUnits]
  omega

theorem csharp_oracle_bit_cap (deltas : List (BitVec 2176))
    (queries : deltas.length ≤ 16646018) :
    csharpOracleBitUnits deltas ≤ 102113332819200 := by
  simp only [csharpOracleBitUnits, sharedQueryBitUnits,
    csharpDeltaStepBitUnits]
  omega

theorem python_oracle_with_initialization_cap
    (deltas : List (BitVec 2176))
    (queries : deltas.length ≤ 16646018) :
    initialEffectBitUnits + pythonOracleBitUnits deltas ≤
      338605362869504 := by
  have queryCost := python_oracle_bit_cap deltas queries
  rw [initial_effect_bit_units_exact]
  omega

theorem csharp_oracle_with_initialization_cap
    (deltas : List (BitVec 2176))
    (queries : deltas.length ≤ 16646018) :
    initialEffectBitUnits + csharpOracleBitUnits deltas ≤
      102149875692800 := by
  have queryCost := csharp_oracle_bit_cap deltas queries
  rw [initial_effect_bit_units_exact]
  omega

theorem python_oracle_from_recovery (observe : Nat → Bool)
    (deltas : List (BitVec 2176))
    (trace : deltas.length =
      (Cryptopals.GCM64OptimizedController.recover observe).queries) :
    initialEffectBitUnits + pythonOracleBitUnits deltas ≤
      338605362869504 := by
  apply python_oracle_with_initialization_cap deltas
  rw [trace]
  exact Cryptopals.GCM64OptimizedController.recover_query_cap observe

theorem csharp_oracle_from_recovery (observe : Nat → Bool)
    (deltas : List (BitVec 2176))
    (trace : deltas.length =
      (Cryptopals.GCM64OptimizedController.recover observe).queries) :
    initialEffectBitUnits + csharpOracleBitUnits deltas ≤
      102149875692800 := by
  apply csharp_oracle_with_initialization_cap deltas
  rw [trace]
  exact Cryptopals.GCM64OptimizedController.recover_query_cap observe

end Cryptopals.GCM65OracleCacheWork65
