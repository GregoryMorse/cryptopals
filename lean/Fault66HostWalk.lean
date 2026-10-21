import Fault66HostTable

set_option autoImplicit false

/-! Source-shaped point updates for the full baby and giant walks. The
function-valued first-insert table models dictionary lookup extensionally;
concrete Python/C# hash-table representation remains a separate refinement. -/
namespace Cryptopals.Fault66HostWalk

open Cryptopals.IncrementalBabyTable
open Cryptopals.Fault66HostTable

def babyLoop {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) : Nat -> Nat -> G -> (G -> Option Nat) ->
      G × (G -> Option Nat)
  | 0, _, point, entries => (point, entries)
  | fuel + 1, index, point, entries =>
      babyLoop base fuel (index + 1) (point * base)
        (insertFirst entries point index)

theorem baby_loop_invariant {G : Type*} [CommGroup G] [DecidableEq G]
    (base : G) (fuel index : Nat) :
    babyLoop base fuel index (base ^ index) (babyTable base index) =
      (base ^ (index + fuel), babyTable base (index + fuel)) := by
  induction fuel generalizing index with
  | zero => simp [babyLoop]
  | succ remaining ih =>
      have step : base ^ index * base = base ^ (index + 1) := by
        rw [pow_succ]
      have tableStep :
          insertFirst (babyTable base index) (base ^ index) index =
            babyTable base (index + 1) := rfl
      simp only [babyLoop, step, tableStep]
      simpa [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
        using ih (index + 1)

theorem baby_loop_from_identity {G : Type*}
    [CommGroup G] [DecidableEq G] (base : G) (width : Nat) :
    babyLoop base width 0 1 (fun _ => none) =
      (base ^ width, babyTable base width) := by
  simpa [babyTable] using baby_loop_invariant base width 0

def checkGiantPoint {G : Type*} [CommGroup G] [DecidableEq G]
    (entries : G -> Option Nat) (base target : G)
    (upper width giant : Nat) (point : G) : Option Nat :=
  match entries point with
  | none => none
  | some baby =>
      let candidate := giant * width + baby
      if candidate <= upper ∧ base ^ candidate = target then
        some candidate else none

def giantLoop {G : Type*} [CommGroup G] [DecidableEq G]
    (entries : G -> Option Nat) (base target : G)
    (upper width : Nat) (stride : G) : Nat -> Nat -> G -> Option Nat
  | 0, _, _ => none
  | fuel + 1, giant, point =>
      match checkGiantPoint entries base target upper width giant point with
      | some candidate => some candidate
      | none => giantLoop entries base target upper width stride
          fuel (giant + 1) (point * stride)

theorem giant_loop_invariant {G : Type*}
    [CommGroup G] [DecidableEq G] (entries : G -> Option Nat)
    (base target : G) (upper width fuel index : Nat) :
    giantLoop entries base target upper width (base ^ width)⁻¹
      fuel index (target / base ^ (index * width)) =
      (List.range' index fuel).findSome?
        (giantStepWithTable entries base target upper width) := by
  induction fuel generalizing index with
  | zero => simp [giantLoop]
  | succ remaining ih =>
      have current :
          checkGiantPoint entries base target upper width index
            (target / base ^ (index * width)) =
          giantStepWithTable entries base target upper width index := rfl
      have step := Cryptopals.ExecutableBoundedLog.giant_walk_step
        base target width index
      simp only [giantLoop, current, List.range'_succ,
        List.findSome?_cons]
      cases hit : giantStepWithTable entries base target upper width index with
      | some candidate => simp
      | none =>
          rw [step]
          exact ih (index + 1)

theorem giant_loop_full_table {G : Type*}
    [CommGroup G] [DecidableEq G] (base target : G) (upper : Nat) :
    let width := Nat.sqrt upper + 1
    giantLoop (babyTable base width) base target upper width
      (base ^ width)⁻¹ width 0 target =
      tableBoundedLog base target upper := by
  dsimp only
  have invariant := giant_loop_invariant
    (babyTable base (Nat.sqrt upper + 1)) base target upper
    (Nat.sqrt upper + 1) (Nat.sqrt upper + 1) 0
  have same :
      giantStepWithTable (babyTable base (Nat.sqrt upper + 1)) base target
        upper (Nat.sqrt upper + 1) =
      tableGiantStep base target upper (Nat.sqrt upper + 1) := by
    funext giant
    rfl
  rw [same] at invariant
  simpa [tableBoundedLog, List.range_eq_range'] using invariant

def sourceBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  let (point, babies) := babyLoop base width 0 1 (fun _ => none)
  giantLoop babies base target upper width point⁻¹ width 0 target

theorem source_bounded_log_eq_table {G : Type*}
    [CommGroup G] [DecidableEq G] (base target : G) (upper : Nat) :
    sourceBoundedLog base target upper =
      tableBoundedLog base target upper := by
  dsimp only [sourceBoundedLog]
  rw [baby_loop_from_identity]
  exact giant_loop_full_table base target upper

def sourceBoundedAdditiveLog {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) : Option Nat :=
  sourceBoundedLog (Multiplicative.ofAdd base)
    (Multiplicative.ofAdd target) upper

theorem source_bounded_additive_eq_full_table {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (base target : G) (upper : Nat) :
    sourceBoundedAdditiveLog base target upper =
      fullTableAdditiveLog base target upper := by
  exact source_bounded_log_eq_table _ _ upper

theorem source_bounded_additive_recovers_exponent {G : Type*}
    [AddCommGroup G] [DecidableEq G] (base target : G)
    (exponent upper : Nat) (within : exponent <= upper)
    (targetValue : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    sourceBoundedAdditiveLog base target upper = some exponent := by
  rw [source_bounded_additive_eq_full_table]
  exact full_table_additive_recovers_exponent base target exponent upper
    within targetValue orderBound

theorem scanned_prefix_source_bounded_log_exact {G : Type}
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
    sourceBoundedAdditiveLog Cryptopals.ConcreteCurve.challenge60BasePoint
      (secret • Cryptopals.ConcreteCurve.challenge60BasePoint -
        fixed • Cryptopals.ConcreteCurve.challenge60BasePoint)
      upper = some (secret - fixed) := by
  dsimp only
  rw [source_bounded_additive_eq_full_table]
  exact Cryptopals.Fault66HostTable.scanned_prefix_full_table_exact
    point target observe actual valid limit steps stage cursor finalCursor
    known suffix secret result encoded canonical

end Cryptopals.Fault66HostWalk
