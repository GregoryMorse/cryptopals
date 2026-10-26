import SchoofDivisionMemoAssemblyWork

set_option autoImplicit false

/-! Actual tagged/free division-polynomial weighted evaluators. Their
generic local-work and cache premises are discharged by the source
recurrences, derived degree bounds and explicit fresh seed entries. -/
namespace Cryptopals.SchoofDivisionWeightedMemo

open SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients SchoofSignedProductWork
open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning

noncomputable def tagged (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (fuel n : Nat) (cache : Cache SchoofDivisionMemo.Value) :
    SchoofWeightedMemo.Report SchoofDivisionMemo.Value SchoofDivisionMemo.Value :=
  SchoofWeightedMemo.evaluate false (SchoofRecurrenceSchedule.children .tagged)
    (SchoofDivisionMemo.assemble p a b half) (SchoofDivisionMemoAssemblyWork.tagged csharp p a b half)
    fuel n cache

theorem tagged_erasure (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (fuel n : Nat) (cache : Cache SchoofDivisionMemo.Value) :
    SchoofWeightedMemo.erase (tagged csharp p a b half fuel n cache)=
      SchoofDivisionMemo.memoPsi p a b half fuel n cache :=
  SchoofWeightedMemo.evaluate_erasure false _ _ _ fuel n cache

theorem tagged_bound (csharp : Bool) (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b half : Int) (ha : Cell p a) (hb : Cell p b) (hh : Cell p half)
    (halfLaw : (2:ZMod p)*(half:ZMod p)=1) (n : Nat) (selected : n ≤ limit)
    (cache : Cache SchoofDivisionMemo.Value)
    (invariant : SchoofMemoCacheQuery.Invariant (SchoofDivisionMemo.spec p a b half halfLaw) bits cache) :
    (tagged csharp p a b half (n+1) n cache).result=some (SchoofDivisionMemo.spec p a b half halfLaw n) ∧
    SchoofMemoCacheQuery.Invariant (SchoofDivisionMemo.spec p a b half halfLaw) bits
      (tagged csharp p a b half (n+1) n cache).cache ∧
    SchoofWeightedMemoBounds.total (tagged csharp p a b half (n+1) n cache) ≤
      SchoofWeightedMemoBounds.budget false (keys cache).card n bits
        (SchoofDivisionMemoAssemblyWork.taggedBudget height bits limit) :=
  SchoofWeightedMemoBounds.evaluator_bound false .tagged _ _
    (SchoofDivisionMemo.spec p a b half halfLaw) (SchoofDivisionMemo.assemble_spec p a b half halfLaw)
    limit bits _ limitBits
    (SchoofDivisionMemoAssemblyWork.tagged_local_bound csharp p height bits limit large within limitBits
      a b half ha hb hh halfLaw) n selected cache invariant

noncomputable def free (csharp : Bool) (p : Nat) (a b : Int) (factor : List Int)
    (fuel n : Nat) (cache : Cache (List Int)) :
    SchoofWeightedMemo.Report (List Int) (List Int) :=
  SchoofWeightedMemo.evaluate (!csharp) (SchoofRecurrenceSchedule.children .divisionFree)
    (SchoofDivisionFreeMemo.assemble p a b factor)
    (SchoofDivisionMemoAssemblyWork.free csharp p a b factor) fuel n cache

theorem free_erasure (csharp : Bool) (p : Nat) (a b : Int) (factor : List Int)
    (factorLaw : factor=SchoofDivisionFree.psi2Fourth p a b) (fuel n : Nat) (cache : Cache (List Int)) :
    SchoofWeightedMemo.erase (free csharp p a b factor fuel n cache)=
      SchoofDivisionFreeMemo.memoPrePsi p a b fuel n cache := by
  subst factor
  exact SchoofWeightedMemo.evaluate_erasure (!csharp) _ _ _ fuel n cache

theorem free_bound (csharp : Bool) (p height bits limit : Nat) [Fact (Nat.Prime p)]
    (large : 3 < p) (within : p < 2^height) (limitBits : limit.size ≤ bits)
    (a b : Int) (ha : Cell p a) (hb : Cell p b) (factor : List Int)
    (factorLaw : factor=SchoofDivisionFree.psi2Fourth p a b) (factorBound : Bounded height 7 factor)
    (n : Nat) (selected : n ≤ limit) (cache : Cache (List Int))
    (invariant : SchoofMemoCacheQuery.Invariant (SchoofDivisionFreeMemo.spec p a b) bits cache) :
    (free csharp p a b factor (n+1) n cache).result=some (SchoofDivisionFreeMemo.spec p a b n) ∧
    SchoofMemoCacheQuery.Invariant (SchoofDivisionFreeMemo.spec p a b) bits
      (free csharp p a b factor (n+1) n cache).cache ∧
    SchoofWeightedMemoBounds.total (free csharp p a b factor (n+1) n cache) ≤
      SchoofWeightedMemoBounds.budget (!csharp) (keys cache).card n bits
        (SchoofDivisionMemoAssemblyWork.freeBudget height bits limit) := by
  have assembly : ∀ index, SchoofDivisionFreeMemo.assemble p a b factor index
      ((SchoofRecurrenceSchedule.children .divisionFree index).map (SchoofDivisionFreeMemo.spec p a b))=
        some (SchoofDivisionFreeMemo.spec p a b index) := by
    intro index
    rw [factorLaw]
    exact SchoofDivisionFreeMemo.assemble_spec p a b index
  exact SchoofWeightedMemoBounds.evaluator_bound (!csharp) .divisionFree _ _
    (SchoofDivisionFreeMemo.spec p a b) assembly limit bits _ limitBits
    (SchoofDivisionMemoAssemblyWork.free_local_bound csharp p height bits limit large within limitBits
      a b ha hb factor factorBound) n selected cache invariant

theorem seeds_invariant (p bits : Nat) (a b : Int) (enough : 3 ≤ bits) :
    SchoofMemoCacheQuery.Invariant (SchoofDivisionFreeMemo.spec p a b) bits
      (SchoofDivisionFreeMemo.seeds p a b) := by
  refine ⟨SchoofDivisionFreeMemo.seeds_valid p a b,?_,?_⟩
  · change ([0,1,2,3,4]:List Nat).Nodup
    decide
  · intro key member
    have present := (SchoofMemoCacheQuery.list_member_iff (SchoofDivisionFreeMemo.seeds p a b) key).mp member
    rw [SchoofDivisionFreeMemo.seeds_keys] at present
    have bounded := Finset.mem_range.mp present
    have size := Nat.size_le_size (by omega : key ≤ 4)
    have four : (4:Nat).size ≤ bits := by change 3 ≤ bits; exact enough
    exact size.trans four

def keyBits (limit : Nat) : Nat := (max limit 4).size

theorem limit_bits (limit : Nat) : limit.size ≤ keyBits limit :=
  Nat.size_le_size (Nat.le_max_left limit 4)

theorem key_bits_three (limit : Nat) : 3 ≤ keyBits limit := by
  have sized := Nat.size_le_size (Nat.le_max_right limit 4)
  exact sized

theorem prepared_factor (p height : Nat) [Fact (Nat.Prime p)] (within : p < 2^height)
    (a b : Int) (ha : Cell p a) (hb : Cell p b) :
    SchoofDivisionBaseWork.fourth p a b=SchoofDivisionFree.psi2Fourth p a b ∧
      Bounded height 7 (SchoofDivisionBaseWork.fourth p a b) :=
  ⟨SchoofDivisionBaseWork.fourth_literal p (Fact.out : Nat.Prime p).one_lt a b ha hb,
    SchoofDivisionBaseWork.fourth_bounded p height (Fact.out : Nat.Prime p).pos within a b⟩

end Cryptopals.SchoofDivisionWeightedMemo
