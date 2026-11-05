import SEAEntrySamplerWork
import SEAEntryScreenWork
import SEAEntryWitnessWork

set_option autoImplicit false
set_option Elab.async false

/-! The field predicate's actual complete finite schedule. The small
screen and n-1 split execute once, then seven fixed bases below 2^64 or
the configured number of freshly sampled bases. None represents an input
error or bounded-sampler exhaustion. This is arithmetic/source semantics;
it does not assert that a probable-prime result implies primality. -/
namespace Cryptopals.SEAEntryPrimalityWork

open SchoofCrtStepWork

abbrev Tables := Nat → SEAEntrySamplerWork.Words

structure Report where
  value : Option Bool
  witnesses : Nat := 0
  samplers : Nat := 0
  draws : Nat := 0
  splits : Nat := 0
  work : Nat

def fixedBases : List Nat := [2, 325, 9375, 28178, 450775, 9780504, 1795265022]

def fixed (csharp : Bool) (n odd shifts : Nat) : List Nat → Report
  | [] => {value := some true, work := 1}
  | basis :: rest =>
      let tested := SEAEntryWitnessWork.compute csharp n basis odd shifts
      if tested.accepted then
        let later := fixed csharp n odd shifts rest
        {later with witnesses := later.witnesses + 1, work := tested.work + later.work + 2}
      else {value := some false, witnesses := 1, work := tested.work + 2}

def control (rounds : Nat) : Nat := 2 * (2 * (rounds.size + 2) + 1)^2 + 8

def sampled (csharp : Bool) (n odd shifts cap rounds : Nat) : Nat → Tables → Report
  | 0, _ => {value := some true, work := 1}
  | fuel + 1, tables =>
      let sample := SEAEntrySamplerWork.compute (n - 3) cap (tables (rounds - (fuel + 1)))
      let paid := sample.work + control rounds
      match sample.value with
      | none => {value := none, samplers := 1, draws := sample.draws, work := paid + 1}
      | some value =>
          let tested := SEAEntryWitnessWork.compute csharp n (2 + value) odd shifts
          let prefixWork := paid + charge 2 value + tested.work + 3
          if tested.accepted then
            let later := sampled csharp n odd shifts cap rounds fuel tables
            {later with
              witnesses := later.witnesses + 1
              samplers := later.samplers + 1
              draws := sample.draws + later.draws
              work := prefixWork + later.work + 2}
          else {
            value := some false
            witnesses := 1
            samplers := 1
            draws := sample.draws
            work := prefixWork + 2}

def sampledRowBudget (n cap rounds : Nat) : Nat :=
  SEAEntrySamplerWork.budget (n - 3) cap + control rounds +
    (2 * (n.size + 2) + 1)^2 + SEAEntryWitnessWork.budget n (n.size + 32) + 6

def preparation (n rounds : Nat) : Nat := charge rounds 1 + charge n 1 + charge n (2^64 : Nat) + 12

def compute (csharp : Bool) (n rounds cap : Nat) (tables : Tables) : Report :=
  if rounds = 0 then {value := none, work := charge rounds 1 + 2} else
    let screened := SEAEntryScreenWork.compute n
    match screened.verdict with
    | some value => {value := some value, work := charge rounds 1 + screened.work + 3}
    | none =>
        let parts := SEAEntrySplitWork.compute (n - 1)
        let done := if n < 2^64 then fixed csharp n parts.odd parts.shifts fixedBases
          else sampled csharp n parts.odd parts.shifts cap rounds rounds tables
        {done with splits := 1, work := screened.work + parts.work + done.work + preparation n rounds}

def budget (n rounds cap : Nat) : Nat :=
  SEAEntryScreenWork.budget n + SEAEntrySplitWork.budget (n - 1) + preparation n rounds +
    fixedBases.length * (SEAEntryWitnessWork.budget n (n.size + 32) + 2) + 1 +
    rounds * sampledRowBudget n cap rounds + 1

theorem fixed_base_bits : ∀ basis ∈ fixedBases, basis.size ≤ 32 := by
  intro basis member
  simp only [fixedBases, List.mem_cons, List.not_mem_nil, or_false] at member
  apply Nat.size_le.mpr
  change basis < 4294967296
  omega

theorem counter_cost (rounds index : Nat) (within : index ≤ rounds) :
    charge index rounds + charge index 1 + 4 ≤ control rounds := by
  have indexBits := Nat.size_le_size within
  have compare := charge_bound index rounds (rounds.size + 2)
    (by simp only [Int.natAbs_natCast]; omega) (by simp only [Int.natAbs_natCast]; omega)
  have increment := charge_bound index 1 (rounds.size + 2)
    (by simp only [Int.natAbs_natCast]; omega) (by change 1 ≤ rounds.size + 2; omega)
  unfold control
  omega

theorem fixed_witnesses (csharp : Bool) (n odd shifts : Nat) (bases : List Nat) :
    (fixed csharp n odd shifts bases).witnesses ≤ bases.length := by
  induction bases with
  | nil => rfl
  | cons basis rest ih =>
      rw [fixed]
      split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem fixed_no_entropy (csharp : Bool) (n odd shifts : Nat) (bases : List Nat) :
    (fixed csharp n odd shifts bases).samplers = 0 ∧ (fixed csharp n odd shifts bases).draws = 0 := by
  induction bases with
  | nil => exact ⟨rfl, rfl⟩
  | cons basis rest ih =>
      rw [fixed]
      split
      · exact ih
      · exact ⟨rfl, rfl⟩

theorem fixed_value (csharp : Bool) (n : Nat) (bases : List Nat) (positive : 0 < n) :
    (fixed csharp n (SEAEntrySplitWork.compute (n - 1)).odd
      (SEAEntrySplitWork.compute (n - 1)).shifts bases).value =
        some (bases.all (Rsa39MillerRabinSource.witnessPass n)) := by
  induction bases with
  | nil => rfl
  | cons basis rest ih =>
      rw [fixed, SEAEntryWitnessWork.source_erasure csharp n basis positive]
      by_cases passed : Rsa39MillerRabinSource.witnessPass n basis = true
      · simp only [passed, ite_true, List.all_cons, Bool.true_and]
        exact ih
      · have rejected := Bool.eq_false_iff.mpr passed
        simp only [rejected, Bool.false_eq_true, ite_false, List.all_cons, Bool.false_and]

theorem fixed_complete_cost (csharp : Bool) (n odd shifts inputBits : Nat) (bases : List Nat)
    (positive : 0 < n) (oddBound : odd ≤ n) (shiftsBound : shifts ≤ n.size)
    (basisBits : ∀ basis ∈ bases, basis.size ≤ inputBits) :
    (fixed csharp n odd shifts bases).work ≤ bases.length * (SEAEntryWitnessWork.budget n inputBits + 2) + 1 := by
  induction bases with
  | nil => simp [fixed]
  | cons basis rest ih =>
      have first := SEAEntryWitnessWork.complete_cost csharp n basis odd shifts inputBits positive
        (basisBits basis List.mem_cons_self) oddBound shiftsBound
      have later := ih (fun basis member => basisBits basis (List.mem_cons_of_mem _ member))
      rw [fixed]
      split <;> dsimp only <;> simp only [List.length_cons, Nat.add_mul, Nat.one_mul] <;> omega

theorem sampled_counts (csharp : Bool) (n odd shifts cap rounds fuel : Nat) (tables : Tables) :
    (sampled csharp n odd shifts cap rounds fuel tables).witnesses ≤ fuel ∧
      (sampled csharp n odd shifts cap rounds fuel tables).samplers ≤ fuel ∧
      (sampled csharp n odd shifts cap rounds fuel tables).draws ≤ fuel * cap := by
  induction fuel with
  | zero => simp [sampled]
  | succ fuel ih =>
      have sample := SEAEntrySamplerWork.compute_draws (n - 3) cap (tables (rounds - (fuel + 1)))
      rw [sampled]
      dsimp only
      split
      · dsimp only
        simp only [Nat.add_mul, Nat.one_mul]
        exact ⟨by omega, by omega, by omega⟩
      · split <;> dsimp only <;> simp only [Nat.add_mul, Nat.one_mul] <;>
          exact ⟨by omega, by omega, by omega⟩

theorem sampled_complete_cost (csharp : Bool) (n odd shifts cap rounds fuel : Nat) (tables : Tables)
    (positive : 0 < n) (oddBound : odd ≤ n) (shiftsBound : shifts ≤ n.size)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (n - 3)) :
    (sampled csharp n odd shifts cap rounds fuel tables).work ≤ fuel * sampledRowBudget n cap rounds + 1 := by
  induction fuel with
  | zero => simp [sampled]
  | succ fuel ih =>
      have sample := SEAEntrySamplerWork.complete_cost (n - 3) cap (tables (rounds - (fuel + 1)))
        (wordWidth (rounds - (fuel + 1)))
      rw [sampled]
      dsimp only
      split
      · dsimp only
        simp only [Nat.add_mul, Nat.one_mul]
        unfold sampledRowBudget
        omega
      · rename_i value returned
        have valueRange := SEAEntrySamplerWork.compute_some_range (n - 3) cap
          (tables (rounds - (fuel + 1))) value returned
        have basisBound : 2 + value < n := by omega
        have first := SEAEntryWitnessWork.complete_cost csharp n (2 + value) odd shifts (n.size + 32) positive
          ((Nat.size_le_size (Nat.le_of_lt basisBound)).trans (by omega)) oddBound shiftsBound
        have valueBits := Nat.size_le_size (Nat.le_of_lt (show value < n by omega))
        have addition := charge_bound 2 value (n.size + 2)
          (by change 2 ≤ n.size + 2; omega) (by simp only [Int.natAbs_natCast]; omega)
        split <;> dsimp only <;> simp only [Nat.add_mul, Nat.one_mul] <;>
          unfold sampledRowBudget at ih ⊢ <;> omega

theorem split_calls (csharp : Bool) (n rounds cap : Nat) (tables : Tables) :
    (compute csharp n rounds cap tables).splits ≤ 1 := by
  unfold compute
  split
  · change (0 : Nat) ≤ 1; omega
  · dsimp only
    split
    · change (0 : Nat) ≤ 1; omega
    · exact Nat.le_refl _

theorem complete_cost (csharp : Bool) (n rounds cap : Nat) (tables : Tables)
    (wordWidth : ∀ round index, (tables round index).length = SEAEntrySamplerWork.width (n - 3)) :
    (compute csharp n rounds cap tables).work ≤ budget n rounds cap := by
  have screened := SEAEntryScreenWork.complete_cost n
  have parts := SEAEntrySplitWork.complete_cost (n - 1)
  unfold compute
  split
  · dsimp only
    unfold budget preparation
    omega
  · dsimp only
    split
    · dsimp only
      unfold budget preparation
      omega
    · rename_i entered
      have domain := SEAEntryScreenWork.enters_domain n entered
      have component := SEAEntrySplitWork.component_bounds (n - 1)
      have oddBound : (SEAEntrySplitWork.compute (n - 1)).odd ≤ n := by omega
      have shiftsBound : (SEAEntrySplitWork.compute (n - 1)).shifts ≤ n.size :=
        component.2.trans (Nat.size_le_size (Nat.sub_le n 1))
      have fixedCost := fixed_complete_cost csharp n _ _ (n.size + 32) fixedBases (by omega) oddBound shiftsBound
        (fun basis member => (fixed_base_bits basis member).trans (by omega))
      have sampledCost := sampled_complete_cost csharp n _ _ cap rounds rounds tables (by omega) oddBound shiftsBound wordWidth
      dsimp only
      split <;> dsimp only [budget] <;> omega

end Cryptopals.SEAEntryPrimalityWork
