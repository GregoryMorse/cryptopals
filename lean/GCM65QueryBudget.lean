import GCM64QueryTrace

set_option autoImplicit false

/-! The Challenge 65 host makes one affine authentication query, runs the
same-victim Challenge 64 key recovery, then authenticates its final fallback
packet. The last two queries surround the Challenge 64 trace. -/
namespace Cryptopals.GCM65QueryBudget

open Cryptopals.GCM64QueryTrace

theorem same_victim_fallback_query_cap
    (rounds : Nat) (rank queries : Nat → Nat)
    (initial : rank 0 = 0)
    (advances : ∀ index < rounds,
      rank index + 1 ≤ rank (index + 1))
    (active : ∀ index < rounds, rank index < 127)
    (grayCap : ∀ index < rounds, queries index ≤ 131071) :
    (∑ index ∈ Finset.range rounds, queries index) + 3 ≤ 16646020 := by
  have fallback := variable_scan_total_query_bound rounds rank queries
    initial advances active grayCap
  omega

end Cryptopals.GCM65QueryBudget
