import SEAEtaE4Schedule

set_option autoImplicit false

/-! Generated scalar states of the divisor/multiple E4 loop. Each multiple
is visited once per divisor, so the pre-update value is exactly the sum
from earlier divisors. Every reached row prefix is nonnegative and below
the complete next row; its coefficient envelope is derived from inputs. -/
namespace Cryptopals.SEAEtaE4Values

open SEAEtaE4Schedule

def delta (divisor : Nat) : Int := (240*divisor*divisor*divisor : Nat)
def contribution (n divisor : Nat) : Int := if 0 < divisor ∧ divisor ∣ n then delta divisor else 0

def cell (precision n completed : Nat) : Int :=
  if n=0 then 1 else if n < precision then ∑ d∈Finset.range completed,contribution n d else 0

def rowSum (divisor completed n : Nat) : Int :=
  ∑ index∈Finset.range completed,if n=point divisor index then delta divisor else 0

def rowState (precision divisor completed n : Nat) : Int := cell precision n divisor+rowSum divisor completed n
def cap (precision : Nat) : Nat := 240*precision^4+1

theorem delta_nonnegative (divisor : Nat) : 0 ≤ delta divisor := Int.natCast_nonneg _

theorem contribution_nonnegative (n divisor : Nat) : 0 ≤ contribution n divisor := by
  unfold contribution
  split
  · exact delta_nonnegative divisor
  · exact le_refl _

theorem cell_nonnegative (precision n completed : Nat) : 0 ≤ cell precision n completed := by
  unfold cell
  split
  · decide
  · split
    · exact Finset.sum_nonneg (fun d _ => contribution_nonnegative n d)
    · exact le_refl _

theorem cell_monotone (precision n before after : Nat) (order : before ≤ after) :
    cell precision n before ≤ cell precision n after := by
  unfold cell
  split
  · exact le_refl _
  · split
    · exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.range_mono order)
        (by intro d _ _; exact contribution_nonnegative n d)
    · exact le_refl _

theorem cell_next (precision n divisor : Nat) (inside : n < precision) :
    cell precision n (divisor+1)=cell precision n divisor+
      if 0 < n ∧ 0 < divisor ∧ divisor ∣ n then delta divisor else 0 := by
  by_cases zero : n=0
  · subst n; simp [cell]
  · have positive : 0 < n := by omega
    simp only [cell,zero,ite_false,inside,ite_true,Finset.sum_range_succ,contribution,positive,true_and]

theorem initial_cell (precision n : Nat) : cell precision n 1=if n=0 then 1 else 0 := by
  simp [cell,contribution]

theorem row_sum_nonnegative (divisor completed n : Nat) : 0 ≤ rowSum divisor completed n := by
  apply Finset.sum_nonneg
  intro index _
  split
  · exact delta_nonnegative divisor
  · exact le_refl _

theorem row_sum_present (divisor completed n index : Nat) (positive : 0 < divisor)
    (inside : index < completed) (hit : n=point divisor index) : rowSum divisor completed n=delta divisor := by
  have unique (other : Nat) : (n=point divisor other) ↔ other=index := by
    constructor
    · intro same; exact point_injective divisor positive (same.symm.trans hit)
    · intro same; simpa only [same] using hit
  simp only [rowSum,unique,Finset.sum_ite_eq',Finset.mem_range.mpr inside,ite_true]

theorem row_sum_absent (divisor completed n : Nat)
    (absent : ∀ index < completed,n ≠ point divisor index) : rowSum divisor completed n=0 := by
  apply Finset.sum_eq_zero
  intro index member
  exact ite_eq_right (absent index (Finset.mem_range.mp member))

theorem row_step (precision divisor completed n : Nat) :
    rowState precision divisor (completed+1) n=
      if n=point divisor completed then rowState precision divisor completed n+delta divisor
      else rowState precision divisor completed n := by
  by_cases hit : n=point divisor completed <;>
    simp [rowState,rowSum,Finset.sum_range_succ,hit,add_assoc]

theorem row_complete (precision divisor n : Nat) (positive : 0 < precision) (hd : 0 < divisor)
    (inside : n < precision) : rowState precision divisor (rowCount precision divisor) n=cell precision n (divisor+1) := by
  classical
  by_cases present : ∃ index < rowCount precision divisor,n=point divisor index
  · obtain ⟨index,entered,hit⟩ := present
    have law := (row_hits_iff precision divisor n positive hd).mp ⟨index,entered,hit⟩
    have criterion : 0 < n ∧ 0 < divisor ∧ divisor ∣ n := ⟨law.1,hd,law.2.2⟩
    rw [rowState,row_sum_present divisor _ n index hd entered hit,cell_next precision n divisor inside]
    simp only [criterion,and_true,ite_true]
  · have absent : ∀ index < rowCount precision divisor,n ≠ point divisor index :=
      fun index entered hit => present ⟨index,entered,hit⟩
    have criterion : ¬(0 < n ∧ 0 < divisor ∧ divisor ∣ n) := by
      intro valid
      exact present ((row_hits_iff precision divisor n positive hd).mpr ⟨valid.1,inside,valid.2.2⟩)
    rw [rowState,row_sum_absent divisor _ n absent,cell_next precision n divisor inside]
    simp only [criterion,ite_false]

theorem before_write (precision divisor index : Nat) (positive : 0 < divisor) :
    rowState precision divisor index (point divisor index)=cell precision (point divisor index) divisor := by
  have absent : ∀ earlier < index,point divisor index ≠ point divisor earlier := by
    intro earlier before same
    exact no_earlier_hit divisor index earlier positive before same.symm
  rw [rowState,row_sum_absent divisor index _ absent,add_zero]

theorem prefix_next_bounds (precision divisor completed n : Nat) (positive : 0 < precision)
    (hd : 0 < divisor) (inside : n < precision) (prefixBound : completed ≤ rowCount precision divisor) :
    0 ≤ rowState precision divisor completed n ∧ rowState precision divisor completed n ≤ cell precision n (divisor+1) := by
  classical
  constructor
  · exact add_nonneg (cell_nonnegative precision n divisor) (row_sum_nonnegative divisor completed n)
  · by_cases present : ∃ index < completed,n=point divisor index
    · obtain ⟨index,entered,hit⟩ := present
      have allEntered : index < rowCount precision divisor := lt_of_lt_of_le entered prefixBound
      calc
        rowState precision divisor completed n = rowState precision divisor (rowCount precision divisor) n := by
          rw [rowState,rowState,row_sum_present divisor completed n index hd entered hit,
            row_sum_present divisor _ n index hd allEntered hit]
        _ ≤ cell precision n (divisor+1) := (row_complete precision divisor n positive hd inside).le
    · have absent : ∀ index < completed,n ≠ point divisor index := fun index entered hit => present ⟨index,entered,hit⟩
      rw [rowState,row_sum_absent divisor completed n absent,add_zero]
      exact cell_monotone precision n divisor (divisor+1) (by omega)

theorem source_cell (precision n : Nat) : cell precision n precision=SEAEtaJUnit.sourceE4Cell (R := Int) precision n := by
  by_cases zero : n=0
  · simp [cell,SEAEtaJUnit.sourceE4Cell,zero]
  · by_cases inside : n < precision
    · simp [cell,SEAEtaJUnit.sourceE4Cell,zero,inside,contribution,delta,pow_succ,mul_assoc]
    · simp [cell,SEAEtaJUnit.sourceE4Cell,zero,inside]

theorem contribution_bound (precision n divisor : Nat) (within : divisor ≤ precision) :
    contribution n divisor ≤ delta precision := by
  have multiplied := Nat.mul_le_mul_left 240 (Nat.mul_le_mul (Nat.mul_le_mul within within) within)
  have bound : delta divisor ≤ delta precision := by
    have castBound : ((240*(divisor*divisor*divisor) : Nat) : Int) ≤
        ((240*(precision*precision*precision) : Nat) : Int) := by exact_mod_cast multiplied
    simpa only [delta,Nat.mul_assoc] using castBound
  unfold contribution
  split
  · exact bound
  · exact delta_nonnegative precision

theorem cell_bound (precision n completed : Nat) (within : completed ≤ precision) : cell precision n completed ≤ (cap precision : Int) := by
  have mass : (precision : Int)*delta precision ≤ (cap precision : Int) := by
    unfold delta cap
    push_cast
    nlinarith
  unfold cell
  split
  · have bound : (1 : Nat) ≤ cap precision := by unfold cap; omega
    exact_mod_cast bound
  · split
    · have sum := Finset.sum_le_sum (fun d (member : d∈Finset.range completed) =>
        contribution_bound precision n d (by have := Finset.mem_range.mp member; omega))
      simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul] at sum
      have order : (completed : Int) ≤ precision := by exact_mod_cast within
      exact sum.trans ((mul_le_mul_of_nonneg_right order (delta_nonnegative precision)).trans mass)
    · exact Int.natCast_nonneg _

theorem every_prefix_bound (precision divisor completed n : Nat) (positive : 0 < precision)
    (hd : 0 < divisor) (entered : divisor < precision) (inside : n < precision)
    (prefixBound : completed ≤ rowCount precision divisor) :
    0 ≤ rowState precision divisor completed n ∧ rowState precision divisor completed n ≤ (cap precision : Int) :=
  ⟨(prefix_next_bounds precision divisor completed n positive hd inside prefixBound).1,
    (prefix_next_bounds precision divisor completed n positive hd inside prefixBound).2.trans
      (cell_bound precision n (divisor+1) (by omega))⟩

theorem nonnegative_bits (value : Int) (maximum : Nat) (bounds : 0 ≤ value ∧ value ≤ (maximum : Int)) :
    value.natAbs.size ≤ maximum.size := by
  have same : (value.natAbs : Int)=value := by rw [Int.natCast_natAbs,abs_of_nonneg bounds.1]
  have castBound : (value.natAbs : Int) ≤ maximum := by rw [same]; exact bounds.2
  have raw : value.natAbs ≤ maximum := by exact_mod_cast castBound
  exact Nat.size_le_size raw

theorem cell_bits (precision n completed : Nat) (within : completed ≤ precision) :
    (cell precision n completed).natAbs.size ≤ (cap precision).size :=
  nonnegative_bits _ _ ⟨cell_nonnegative precision n completed,cell_bound precision n completed within⟩

theorem every_prefix_bits (precision divisor completed n : Nat) (positive : 0 < precision)
    (hd : 0 < divisor) (entered : divisor < precision) (inside : n < precision)
    (prefixBound : completed ≤ rowCount precision divisor) :
    (rowState precision divisor completed n).natAbs.size ≤ (cap precision).size :=
  nonnegative_bits _ _ (every_prefix_bound precision divisor completed n positive hd entered inside prefixBound)

end Cryptopals.SEAEtaE4Values
