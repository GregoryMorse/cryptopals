import GCM64GrayScan
import Mathlib.Algebra.Order.BigOperators.Group.Finset

/-! A source-shaped aggregate cost theorem for the Challenge 64 controller.
Each accepted round raises the independently checked binary rank; its Gray
scan reports an actual, potentially different, number of oracle queries. -/
namespace Cryptopals.GCM64QueryTrace

theorem rank_trace_bounds_rounds (rounds : Nat) (rank : Nat → Nat)
    (initial : rank 0 = 0)
    (advances : ∀ index < rounds,
      rank index + 1 ≤ rank (index + 1))
    (active : ∀ index < rounds, rank index < 127) :
    rounds ≤ 127 := by
  have lower : ∀ index ≤ rounds, index ≤ rank index := by
    intro index within
    induction index with
    | zero => simp [initial]
    | succ previous ih =>
        have previousWithin : previous ≤ rounds := by omega
        have before := ih previousWithin
        have advanced := advances previous (by omega)
        omega
  by_cases zero : rounds = 0
  · omega
  · have before := lower (rounds - 1) (by omega)
    have guarded := active (rounds - 1) (by omega)
    omega

/-- Unlike a fixed per-round product, this sums each observed Gray scan's
actual query count. The final zero-key probe contributes exactly one. -/
theorem variable_scan_total_query_bound
    (rounds : Nat) (rank queries : Nat → Nat)
    (initial : rank 0 = 0)
    (advances : ∀ index < rounds,
      rank index + 1 ≤ rank (index + 1))
    (active : ∀ index < rounds, rank index < 127)
    (grayCap : ∀ index < rounds, queries index ≤ 131071) :
    (∑ index ∈ Finset.range rounds, queries index) + 1 ≤ 16646018 := by
  have roundCap := rank_trace_bounds_rounds rounds rank initial advances active
  have scanCap :
      (∑ index ∈ Finset.range rounds, queries index) ≤
        rounds * 131071 := by
    calc
      _ ≤ ∑ _index ∈ Finset.range rounds, 131071 := by
        apply Finset.sum_le_sum
        intro index member
        exact grayCap index (Finset.mem_range.mp member)
      _ = rounds * 131071 := by simp
  omega

end Cryptopals.GCM64QueryTrace
