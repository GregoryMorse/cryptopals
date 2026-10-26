import SchoofDivisionWeightedPublicFree
import SchoofWeightedReportSequence

set_option autoImplicit false

/-! Retained tagged sessions: actual generated values, bounded linear scans,
and exact erasure to the existing source recurrence for any supplied list. -/
namespace Cryptopals.SchoofDivisionWeightedSession

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning

noncomputable def run (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (indices : List Nat) (cache : Cache SchoofDivisionMemo.Value) :=
  SchoofWeightedMemoBounds.session false (SchoofDivisionMemo.assemble p a b half)
    (SchoofDivisionMemoAssemblyWork.tagged csharp p a b half) indices cache

theorem step_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (indices : List Nat) (cache : Cache SchoofDivisionMemo.Value) :
    SchoofWeightedMemo.erase (run csharp p a b half indices cache)=
      SchoofMemoizedRecurrence.children
        (fun n state => SchoofDivisionMemo.memoPsi p a b half (n+1) n state) indices cache := by
  unfold run SchoofWeightedMemoBounds.session
  rw [SchoofWeightedMemo.children_erasure]
  congr 1
  funext n state
  exact SchoofDivisionWeightedMemo.tagged_erasure csharp p a b half (n+1) n state

theorem bound (csharp : Bool) (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b half : Int) (ha : SchoofCanonicalCoefficients.Cell p a) (hb : SchoofCanonicalCoefficients.Cell p b)
    (hh : SchoofCanonicalCoefficients.Cell p half) (halfLaw : (2:ZMod p)*(half:ZMod p)=1)
    (indices : List Nat) (selected : ∀ n ∈ indices, n ≤ limit)
    (cache : Cache SchoofDivisionMemo.Value)
    (invariant : SchoofMemoCacheQuery.Invariant (SchoofDivisionMemo.spec p a b half halfLaw) bits cache) :
    (run csharp p a b half indices cache).result=some (indices.map (SchoofDivisionMemo.spec p a b half halfLaw)) ∧
    SchoofMemoCacheQuery.Invariant (SchoofDivisionMemo.spec p a b half halfLaw) bits
      (run csharp p a b half indices cache).cache ∧
    SchoofWeightedMemoBounds.total (run csharp p a b half indices cache) ≤
      SchoofWeightedMemoBounds.sessionBudget false (keys cache).card bits
        (SchoofDivisionMemoAssemblyWork.taggedBudget height bits limit) indices :=
  SchoofWeightedMemoBounds.session_bound false _ _ _
    (SchoofDivisionMemo.assemble_spec p a b half halfLaw) limit bits _ limitBits
    (SchoofDivisionMemoAssemblyWork.tagged_local_bound csharp p height bits limit large within limitBits
      a b half ha hb hh halfLaw) indices selected cache invariant

end Cryptopals.SchoofDivisionWeightedSession
