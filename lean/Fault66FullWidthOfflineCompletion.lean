import Fault66OfflineCompletion
import Fault66FullBudget

set_option autoImplicit false
set_option Elab.async false

/-! A deterministic mathematical fallback for canonical full-width scalars.
It is exact even when every fault probe exhausts. Its worst-case bounded-log
search is enormous (roughly 2^62 baby/giant operations), so this theorem
does not replace the efficient full-width hazard/work obligation. -/
namespace Cryptopals.Fault66FullWidthOfflineCompletion

open Cryptopals.Fault66OfflineCompletion

private theorem expected_bits_length (actual : Nat → Bool)
    (steps stage : Nat) :
    (Cryptopals.FaultOracle.expectedBits actual steps stage).length = steps := by
  induction steps generalizing stage with
  | zero => rfl
  | succ remaining ih =>
      simp [Cryptopals.FaultOracle.expectedBits, ih]

theorem partial_scan_125bit_offline_total {G : Type}
    (point : Nat → Option G) (target : Nat → G → Option Bool)
    (observe : G → Bool) (actual : Nat → Bool)
    (valid : ∀ stage x bit,
      Cryptopals.FaultOracle.indexedProbe point (target stage) observe x =
        some bit → bit = actual stage)
    (limit steps stage cursor : Nat) (tail : List Bool)
    (length125 : steps + tail.length = 124)
    (secret : Nat)
    (canonical : secret < Cryptopals.ConcreteCurve.challenge60Order)
    (encoded : secret = hostPrefixValue
      ((true :: Cryptopals.FaultOracle.expectedBits actual steps stage) ++ tail)) :
    let learned := (recoverUntilExhaustion point target observe
      limit steps stage cursor).1
    ∃ unknown : List Bool,
      unknown.length ≤ 124 ∧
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
  have unknownWidth : unknown.length ≤ 124 := by
    simp only [List.length_append, unknown]
    simp only [List.length_append] at recoveredLength
    omega
  have interval := host_prefix_interval (true :: learned) unknown
  rw [← encodedLearned] at interval
  refine ⟨unknown, unknownWidth, encodedLearned, ?_⟩
  exact host_known_prefix_offline_exact learned unknown.length secret
    canonical interval

theorem offline_baby_table_width (remaining fixed : Nat)
    (width : remaining ≤ 124) :
    Nat.sqrt (min (2 ^ remaining - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)) + 1 ≤
        2 ^ 62 := by
  have powerBound : 2 ^ remaining ≤ 2 ^ 124 :=
    pow_le_pow_right₀ (by norm_num : (1 : Nat) ≤ 2) width
  have positive : 0 < 2 ^ remaining := pow_pos (by norm_num) _
  have upper : min (2 ^ remaining - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed) <
        2 ^ 124 := by
    have left := min_le_left (2 ^ remaining - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)
    omega
  have square : (2 ^ 62 : Nat) * 2 ^ 62 = 2 ^ 124 := by
    rw [← pow_add]
  have root : Nat.sqrt (min (2 ^ remaining - 1)
      (Cryptopals.ConcreteCurve.challenge60Order - 1 - fixed)) <
        2 ^ 62 := Nat.sqrt_lt.mpr (by rw [square]; exact upper)
  omega

end Cryptopals.Fault66FullWidthOfflineCompletion
