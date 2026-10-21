import Fault66ProbeMap
import Fault66HostWalk

set_option autoImplicit false

/-! The bounded-log walk using the explicit collision-probing baby table and
the already proved source-shaped giant updates. The concrete host array and
affine-coordinate refinements remain separate. -/
namespace Cryptopals.Fault66ProbeWalk

def probeBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (capacity : ℕ) [NeZero capacity]
    (hash : G → ZMod capacity) (base target : G) (upper : ℕ) :
    Option ℕ :=
  let width := Nat.sqrt upper + 1
  let babies := Cryptopals.Fault66ProbeMap.sourceBabyTable
    capacity hash base width
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => Cryptopals.Fault66ProbeMap.lookup
      capacity babies hash query)
    base target upper width (base ^ width)⁻¹ width 0 target

theorem probe_bounded_eq_source {G : Type*}
    [CommGroup G] [DecidableEq G]
    (capacity : ℕ) [NeZero capacity]
    (hash : G → ZMod capacity) (base target : G) (upper : ℕ)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ capacity) :
    probeBoundedLog capacity hash base target upper =
      Cryptopals.Fault66HostWalk.sourceBoundedLog base target upper := by
  unfold probeBoundedLog
  have entriesEqual :
      (fun query => Cryptopals.Fault66ProbeMap.lookup capacity
        (Cryptopals.Fault66ProbeMap.sourceBabyTable capacity hash base
          (Nat.sqrt upper + 1)) hash query) =
      Cryptopals.IncrementalBabyTable.babyTable base
        (Nat.sqrt upper + 1) := by
    funext query
    exact (Cryptopals.Fault66ProbeMap.source_baby_table_refines
      capacity hash base (Nat.sqrt upper + 1) (Nat.sqrt upper + 1)
      fits le_rfl).2.1 query
  dsimp only
  rw [entriesEqual]
  unfold Cryptopals.Fault66HostWalk.sourceBoundedLog
  dsimp only
  rw [Cryptopals.Fault66HostWalk.baby_loop_from_identity]

theorem probe_bounded_recovers_exponent {G : Type*}
    [CommGroup G] [DecidableEq G]
    (capacity : ℕ) [NeZero capacity]
    (hash : G → ZMod capacity) (base target : G)
    (exponent upper : ℕ)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ capacity)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    probeBoundedLog capacity hash base target upper = some exponent := by
  rw [probe_bounded_eq_source capacity hash base target upper fits,
    Cryptopals.Fault66HostWalk.source_bounded_log_eq_table]
  exact Cryptopals.IncrementalBabyTable.table_bounded_log_recovers_exponent
    base target exponent upper within targetValue orderBound

def probeBoundedAdditiveLog {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (capacity : ℕ) [NeZero capacity]
    (hash : Multiplicative G → ZMod capacity)
    (base target : G) (upper : ℕ) : Option ℕ :=
  probeBoundedLog capacity hash (Multiplicative.ofAdd base)
    (Multiplicative.ofAdd target) upper

theorem probe_bounded_additive_recovers_exponent {G : Type*}
    [AddCommGroup G] [DecidableEq G]
    (capacity : ℕ) [NeZero capacity]
    (hash : Multiplicative G → ZMod capacity)
    (base target : G) (exponent upper : ℕ)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ capacity)
    (within : exponent ≤ upper) (targetValue : target = exponent • base)
    (orderBound : upper < addOrderOf base) :
    probeBoundedAdditiveLog capacity hash base target upper =
      some exponent := by
  unfold probeBoundedAdditiveLog
  rw [probe_bounded_eq_source capacity hash
    (Multiplicative.ofAdd base) (Multiplicative.ofAdd target) upper fits]
  exact Cryptopals.Fault66HostWalk.source_bounded_additive_recovers_exponent
    base target exponent upper within targetValue orderBound

theorem challenge_base_probe_recovers
    (capacity : ℕ) [NeZero capacity]
    (hash : Multiplicative
      ((Cryptopals.ConcreteCurve.curve 11279326).Point) →
        ZMod capacity)
    (target : (Cryptopals.ConcreteCurve.curve 11279326).Point)
    (exponent upper : ℕ)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ capacity)
    (within : exponent ≤ upper)
    (targetValue : target =
      exponent • Cryptopals.ConcreteCurve.challenge60BasePoint)
    (orderBound : upper < Cryptopals.ConcreteCurve.challenge60Order) :
    probeBoundedAdditiveLog capacity hash
      Cryptopals.ConcreteCurve.challenge60BasePoint target upper =
        some exponent := by
  exact probe_bounded_additive_recovers_exponent capacity hash
    Cryptopals.ConcreteCurve.challenge60BasePoint target
    exponent upper fits within targetValue
    (by simpa [Cryptopals.ConcreteCurve.challenge60_base_exact_order]
      using orderBound)

end Cryptopals.Fault66ProbeWalk
