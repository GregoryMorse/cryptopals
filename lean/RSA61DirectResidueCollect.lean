import RSA61DirectResidueBitWork
import RSA61DirectCollect

set_option autoImplicit false
set_option Elab.async false

/-! Compose the manual, bit-priced residue scans over the factor list.
The result is extensionally the abstract direct-log record route. -/
namespace Cryptopals.RSA61DirectResidueCollect

open RSA61DirectResidueBitWork
open RSA61DirectResidueLog
open RSA61DirectCollect
open RSA61DirectLocalLog

variable (n : Nat) [NeZero n]

def collectBits (base target : (ZMod n)ˣ) (period : Nat) :
    List Nat → Option (List SubgroupCrt57.Congruence) × Nat
  | [] => (some [], 0)
  | factor :: rest =>
      let first := directResidueBits n base target period factor
      match first.1 with
      | none => (none, first.2)
      | some residue =>
          let tail := collectBits base target period rest
          (tail.1.map (fun records => ((residue : Int), factor) :: records),
            first.2 + tail.2)

theorem collect_bits_value (base target : (ZMod n)ˣ)
    (period : Nat) (factors : List Nat) :
    (collectBits n base target period factors).1 =
      (collect base target period factors).1 := by
  induction factors with
  | nil => rfl
  | cons factor rest ih =>
      have first := direct_residue_bits_value n base target period factor
      rw [direct_residue_eq_group n base target period factor] at first
      rw [← direct_counted_value base target period factor] at first
      cases firstResult : (directResidueBits n base target period factor).1 with
      | none =>
          simp only [collectBits, firstResult, collect, ← first]
      | some residue =>
          simp only [collectBits, firstResult, collect, ← first, ih]

theorem collect_bits_work_le (base target : (ZMod n)ˣ)
    (period : Nat) (factors : List Nat) (positive : 0 < n)
    (modulusBound : n < 2 ^ 128) (periodBound : period < 2 ^ 128)
    (factorBound : ∀ factor ∈ factors, factor < 60001) :
    (collectBits n base target period factors).2 ≤
      factors.length * 7686264000000 := by
  induction factors with
  | nil => simp [collectBits]
  | cons factor rest ih =>
      have first := direct_residue_bits_work_le n base target
        period factor positive modulusBound periodBound
        (factorBound factor (by simp))
      have tail := ih (fun value member =>
        factorBound value (by simp [member]))
      cases firstResult : (directResidueBits n base target period factor).1 with
      | none =>
          simp only [collectBits, firstResult, List.length_cons]
          omega
      | some residue =>
          simp only [collectBits, firstResult, List.length_cons]
          omega

def assembleBits (base target : (ZMod n)ˣ)
    (period : Nat) (factors : List Nat) :
    Option SubgroupCrt57.State :=
  (collectBits n base target period factors).1.bind SubgroupCrt57.run

theorem assemble_bits_matches_table (base target : (ZMod n)ˣ)
    (period exponent : Nat) (factors : List Nat)
    (periodPositive : 0 < period)
    (exactOrder : orderOf base = period)
    (valid : ∀ factor ∈ factors, 0 < factor ∧ factor ∣ period)
    (targetValue : target = base ^ exponent) :
    assembleBits n base target period factors =
      FactoredPowerReconstruction.assemble base target period factors := by
  unfold assembleBits
  rw [collect_bits_value n base target period factors]
  exact assemble_matches_table base target period exponent factors
    periodPositive exactOrder valid targetValue

end Cryptopals.RSA61DirectResidueCollect
