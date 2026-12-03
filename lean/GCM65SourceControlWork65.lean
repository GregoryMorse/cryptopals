import GCM65SourceChooser65
import GCM65HomogeneousCertificateWork65

set_option autoImplicit false

/-! Manual reference charges for bounded host bookkeeping. The efficient
HashSet/dictionary route is a checked alternative; this account uses a linear
list comparison for each explicit-span membership test, independent of hash
quality. All query and round counts come from the certified source policy. -/
namespace Cryptopals.GCM65SourceControlWork65

open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM65SourceChooser65

/-- Per query: selector width bookkeeping, branch and cache index work.
Per round: bounded basis and signature copies, span workspace preparation,
and dependency matrix/list materialization. Final term copies twelve full
packet byte streams. Fixed widths are deliberately charged on every step. -/
def sourceControlBitUnits (queries rounds : Nat) : Nat :=
  queries * (12 * 2176 + 12 * 128 + 12 * 256) +
  rounds * (2 * 2176 * (8 * 2176 + 8 * 2048) +
    2 * 65536 * 2048 + 4 * 3968 * 2176) +
  12 * 131072 * 8 * 16

theorem source_control_bit_units_cap (queries rounds : Nat)
    (queryBound : queries <= 16646018)
    (roundBound : rounds <= 127) :
    sourceControlBitUnits queries rounds <= 569000000000 := by
  unfold sourceControlBitUnits
  omega

theorem source_policy_control_cap (preferred : Preferred)
    (observe : Nat -> Bool) :
    sourceControlBitUnits
      (recoverWith (choose preferred) observe).queries
      (recoverWith (choose preferred) observe).rounds <=
        569000000000 :=
  source_control_bit_units_cap _ _
    (source_policy_query_cap preferred observe)
    (source_policy_round_cap preferred observe)

/-- A manual linear lookup checks at most 2,176 candidate basis signatures
per attempt against at most 65,536 distinct span words. Two 2,048-bit
primitive visits per equality include length/word comparison and branch. -/
def manualSpanLookupBitUnits (rounds : Nat)
    (basisCounts : Fin rounds -> Fin 2 -> Nat) : Nat :=
  ∑ round : Fin rounds, ∑ attempt : Fin 2,
    2 * 2048 * 65536 * basisCounts round attempt

theorem manual_span_lookup_bit_units_cap (rounds : Nat)
    (basisCounts : Fin rounds -> Fin 2 -> Nat)
    (roundBound : rounds <= 127)
    (basisBound : forall round attempt,
      basisCounts round attempt <= 2176) :
    manualSpanLookupBitUnits rounds basisCounts <=
      148365350273024 := by
  have perCall :
      manualSpanLookupBitUnits rounds basisCounts <=
        ∑ _round : Fin rounds, ∑ _attempt : Fin 2,
          2 * 2048 * 65536 * 2176 := by
    unfold manualSpanLookupBitUnits
    apply Finset.sum_le_sum
    intro round _
    apply Finset.sum_le_sum
    intro attempt _
    exact Nat.mul_le_mul_left _ (basisBound round attempt)
  have total :
      (∑ _round : Fin rounds, ∑ _attempt : Fin 2,
        2 * 2048 * 65536 * 2176) =
          rounds * (2 * (2 * 2048 * 65536 * 2176)) := by simp
  rw [total] at perCall
  omega

end Cryptopals.GCM65SourceControlWork65
