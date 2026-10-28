import SEAEtaWeightedBounds
import SEASeriesUnitConstants

set_option autoImplicit false

/-! One literal descending-extraction degree.  The pivot is saved from the
incoming residual, before any writes.  Distinct inner indices touch distinct
cells, so one degree increases integer height only once, not once per cell.
No polynomial-representation or successful-residual premise is required. -/
namespace Cryptopals.SEAEtaExtractionPrefix

open SEASeriesReductionWork

def raw (residual basis : Nat→Int) (shift n : Nat) : Int :=
  residual n-residual shift*basis (n-shift)

def state (context : Context) (residual basis : Nat→Int) (shift completed n : Nat) : Int :=
  if shift ≤ n ∧ n-shift<completed then normalize context (raw residual basis shift n) else residual n

theorem initial (context : Context) (residual basis : Nat→Int) (shift : Nat) :
    state context residual basis shift 0=residual := by
  funext n
  simp only [state,Nat.not_lt_zero,and_false,ite_false]

theorem unvisited (context : Context) (residual basis : Nat→Int) (shift completed n : Nat)
    (future : shift+completed ≤ n) : state context residual basis shift completed n=residual n := by
  have guard : ¬(shift ≤ n ∧ n-shift<completed) := by omega
  simp only [state,guard,ite_false]

theorem earlier_unchanged (context : Context) (residual basis : Nat→Int) (shift completed n : Nat)
    (earlier : n<shift) : state context residual basis shift completed n=residual n := by
  have guard : ¬(shift ≤ n ∧ n-shift<completed) := by omega
  simp only [state,guard,ite_false]

theorem source_step (context : Context) (residual basis : Nat→Int) (shift completed : Nat) :
    state context residual basis shift (completed+1)=
      Function.update (state context residual basis shift completed) (shift+completed)
        (normalize context (state context residual basis shift completed (shift+completed)-
          residual shift*basis completed)) := by
  rw [unvisited context residual basis shift completed (shift+completed) (le_refl _)]
  funext n
  by_cases current : n=shift+completed
  · subst n
    simp only [Function.update_self,state,show shift ≤ shift+completed by omega,
      show shift+completed-shift=completed by omega,show completed<completed+1 by omega,and_self,ite_true,raw]
  · rw [Function.update_of_ne current]
    have guard : (shift ≤ n ∧ n-shift<completed+1)↔(shift ≤ n ∧ n-shift<completed) := by omega
    simp only [state,guard]

theorem saved_pivot_clears (context : Context) (residual basis : Nat→Int) (shift completed : Nat)
    (entered : 0<completed) (head : basis 0=1) : state context residual basis shift completed shift=0 := by
  simp only [state,le_refl,Nat.sub_self,entered,and_self,ite_true,raw,head,mul_one,sub_self,
    SEASeriesUnitConstants.normalize_zero]

theorem product_bits (residual basis : Nat→Int) (shift n residualBits basisBits : Nat)
    (pivot : (residual shift).natAbs.size ≤ residualBits)
    (entry : (basis (n-shift)).natAbs.size ≤ basisBits) :
    (residual shift*basis (n-shift)).natAbs.size ≤ residualBits+basisBits :=
  SchoofCrtStepWork.signed_product_bits _ _ _ _ pivot entry

theorem raw_bits (residual basis : Nat→Int) (shift n residualBits basisBits : Nat)
    (pivot : (residual shift).natAbs.size ≤ residualBits)
    (cell : (residual n).natAbs.size ≤ residualBits)
    (entry : (basis (n-shift)).natAbs.size ≤ basisBits) :
    (raw residual basis shift n).natAbs.size ≤ residualBits+basisBits+1 := by
  have product := product_bits residual basis shift n residualBits basisBits pivot entry
  change (residual n+ -(residual shift*basis (n-shift))).natAbs.size ≤ _
  apply SEAEtaWeightedBounds.signed_add_bits
  · omega
  · simpa only [Int.natAbs_neg] using product

theorem every_prefix_bits (context : Context) (residual basis : Nat→Int)
    (shift completed n residualBits basisBits : Nat)
    (pivot : (residual shift).natAbs.size ≤ residualBits)
    (cell : (residual n).natAbs.size ≤ residualBits)
    (entry : (basis (n-shift)).natAbs.size ≤ basisBits) :
    (state context residual basis shift completed n).natAbs.size ≤
      max residualBits (outputBits context (residualBits+basisBits+1)) := by
  unfold state
  split
  · exact (SEASeriesReductionWork.output_bits context _ _
      (raw_bits residual basis shift n residualBits basisBits pivot cell entry)).trans (Nat.le_max_right _ _)
  · exact cell.trans (Nat.le_max_left _ _)

theorem integer_prefix_bits (context : Context) (residual basis : Nat→Int)
    (shift completed n residualBits basisBits : Nat) (mode : context.modulus=none)
    (pivot : (residual shift).natAbs.size ≤ residualBits)
    (cell : (residual n).natAbs.size ≤ residualBits)
    (entry : (basis (n-shift)).natAbs.size ≤ basisBits) :
    (state context residual basis shift completed n).natAbs.size ≤ residualBits+basisBits+1 := by
  have bounded := every_prefix_bits context residual basis shift completed n residualBits basisBits pivot cell entry
  simpa only [outputBits,mode,Nat.max_eq_right (show residualBits ≤ residualBits+basisBits+1 by omega)] using bounded

theorem shifted_targets_injective (shift left right : Nat) : shift+left=shift+right↔left=right := by omega

theorem complete_cell (context : Context) (residual basis : Nat→Int) (precision shift n : Nat)
    (inside : n<precision) (visited : shift ≤ n) :
    state context residual basis shift (precision-shift) n=normalize context (raw residual basis shift n) := by
  have guard : shift ≤ n ∧ n-shift<precision-shift := by omega
  exact ite_eq_left guard

theorem complete_zero_shift_canonical (context : Context) (residual basis : Nat→Int) (precision n p : Nat)
    (mode : context.modulus=some p) (inside : n<precision) :
    0 ≤ state context residual basis 0 precision n ∧ state context residual basis 0 precision n<(p : Int) := by
  have same := complete_cell context residual basis precision 0 n inside (Nat.zero_le _)
  simp only [Nat.sub_zero] at same
  rw [same]
  exact SEASeriesReductionWork.canonical context _ p mode

end Cryptopals.SEAEtaExtractionPrefix
