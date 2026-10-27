import SchoofCrtLoopWork

set_option autoImplicit false

/-! Computed CRT recovery including width rejection, signed centering and
the final absolute-value check. This finishes the supplied-residue integer
postprocessing; generation of residues and auxiliary-prime search remain
separate counter components. -/
namespace Cryptopals.SchoofCrtRecoveryWork

open SchoofCrtLoopWork SchoofCrtStepWork

def finish (state : Nat × Nat) (stopBound checkBound : Nat) : Option Int :=
  if 2 * stopBound < state.2 then
    let trace := SchoofTraceCRT.centeredTrace state.1 state.2 stopBound
    if trace.natAbs ≤ checkBound then some trace else none
  else none

def finishCost (state : Nat × Nat) (stopBound checkBound : Nat) : Nat :=
  let base := charge 2 stopBound + charge (2 * stopBound : Nat) state.2 + 4
  if 2 * stopBound < state.2 then
    let trace := SchoofTraceCRT.centeredTrace state.1 state.2 stopBound
    base + charge stopBound state.1 +
      (if stopBound < state.1 then charge state.1 state.2 else 0) +
      charge (trace.natAbs : Nat) checkBound + trace.natAbs.size + 12
  else base

def finishBudget (modulusBits stopBits checkBits : Nat) : Nat :=
  let bits := modulusBits + stopBits + checkBits + 2
  5 * (2 * bits + 1) ^ 2 + bits + 16

theorem centered_absolute_bound (trace modulus bound : Nat) (ht : trace < modulus) :
    (SchoofTraceCRT.centeredTrace trace modulus bound).natAbs ≤ modulus := by
  unfold SchoofTraceCRT.centeredTrace
  split
  · exact Int.natAbs_coe_sub_coe_le_of_le (Nat.le_of_lt ht) (Nat.le_refl _)
  · simpa only [Int.natAbs_natCast] using Nat.le_of_lt ht

theorem finish_cost_bound (state : Nat × Nat) (stopBound checkBound modulusBits stopBits checkBits : Nat)
    (ht : state.1 < state.2) (hm : state.2.size ≤ modulusBits)
    (hs : stopBound.size ≤ stopBits) (hc : checkBound.size ≤ checkBits) :
    finishCost state stopBound checkBound ≤ finishBudget modulusBits stopBits checkBits := by
  let bits := modulusBits + stopBits + checkBits + 2
  have tb := (Nat.size_le_size (Nat.le_of_lt ht)).trans hm
  have center := (Nat.size_le_size (centered_absolute_bound state.1 state.2 stopBound ht)).trans hm
  have doubled := product_bits 2 stopBound 2 stopBits (by decide) hs
  have c1 := charge_bound (2 : Int) stopBound bits (by change 2 ≤ bits; omega)
    (by simpa only [Int.natAbs_natCast] using (show stopBound.size ≤ bits by omega))
  have c2 := charge_bound (2 * stopBound : Nat) state.2 bits
    (by simpa only [Int.natAbs_natCast] using (show (2 * stopBound).size ≤ bits by omega))
    (by simpa only [Int.natAbs_natCast] using (show state.2.size ≤ bits by omega))
  have c3 := charge_bound stopBound state.1 bits
    (by simpa only [Int.natAbs_natCast] using (show stopBound.size ≤ bits by omega))
    (by simpa only [Int.natAbs_natCast] using (show state.1.size ≤ bits by omega))
  have c4 := charge_bound state.1 state.2 bits
    (by simpa only [Int.natAbs_natCast] using (show state.1.size ≤ bits by omega))
    (by simpa only [Int.natAbs_natCast] using (show state.2.size ≤ bits by omega))
  have c5 := charge_bound ((SchoofTraceCRT.centeredTrace state.1 state.2 stopBound).natAbs : Nat) checkBound bits
    (by simpa only [Int.natAbs_natCast] using (show (SchoofTraceCRT.centeredTrace state.1 state.2 stopBound).natAbs.size ≤ bits by omega))
    (by simpa only [Int.natAbs_natCast] using (show checkBound.size ≤ bits by omega))
  unfold finishCost finishBudget
  dsimp only
  split <;> (try split) <;> dsimp only [bits] at c1 c2 c3 c4 c5 <;> omega

structure Report where
  result : Option Int
  work : Nat

def recover (steps : List SchoofSourceCRT.Residue) (stopBound checkBound : Nat) : Report :=
  let computed := run steps 0 1
  match computed.result with
  | none => ⟨none, computed.work + 1⟩
  | some state => ⟨finish state stopBound checkBound, computed.work + finishCost state stopBound checkBound + 1⟩

def budget (steps : List SchoofSourceCRT.Residue) (stopBound checkBound : Nat) : Nat :=
  SchoofCrtLoopWork.budget steps 1 +
    finishBudget (1 + sizes steps) stopBound.size checkBound.size + 1

theorem recover_cost_bound (steps : List SchoofSourceCRT.Residue) (stopBound checkBound : Nat) :
    (recover steps stopBound checkBound).work ≤ budget steps stopBound checkBound := by
  have initial := run_cost_bound steps 0 1 1 (by decide) (by decide)
  dsimp only [recover]
  split
  · change (run steps 0 1).work + 1 ≤ _
    unfold budget
    omega
  next state returned =>
    have stateBounds := run_output_bounds steps 0 1 1 (by decide) (by decide) state returned
    have final := finish_cost_bound state stopBound checkBound (1 + sizes steps)
      stopBound.size checkBound.size stateBounds.1 stateBounds.2.2 (Nat.le_refl _) (Nat.le_refl _)
    change (run steps 0 1).work + finishCost state stopBound checkBound + 1 ≤ _
    unfold budget
    omega

theorem recover_eq_source (steps : List SchoofSourceCRT.Residue) (stopBound checkBound : Nat) :
    (recover steps stopBound checkBound).result = SchoofSourceCRT.recover steps stopBound checkBound := by
  have erased := run_eq_source steps 0 1 (by decide)
  dsimp only [recover, SchoofSourceCRT.recover]
  cases computed : (run steps 0 1).result with
  | none =>
      rw [computed] at erased
      cases instructions : SchoofSourceCRT.instructions steps 1 with
      | none => rfl
      | some program => simp only [instructions, Option.map_none, Option.map_some] at erased; contradiction
  | some state =>
      rw [computed] at erased
      cases instructions : SchoofSourceCRT.instructions steps 1 with
      | none => simp only [instructions, Option.map_none, Option.map_some] at erased; contradiction
      | some program =>
          simp only [instructions, Option.map_some] at erased
          have same := Option.some.inj erased
          change castState state = SchoofTraceCRT.accumulate program (0, 1) at same
          change finish state stopBound checkBound = finish
            ((SchoofTraceCRT.accumulate program (0, 1)).1.toNat,
              (SchoofTraceCRT.accumulate program (0, 1)).2.toNat) stopBound checkBound
          rw [← same]
          simp only [castState, Int.toNat_natCast, Prod.mk.eta]

theorem recovers_bounded_trace (actual : Int) (steps : List SchoofSourceCRT.Residue)
    (stopBound checkBound : Nat) (valid : SchoofSourceCRT.ValidResidues actual steps 1)
    (wide : 2 * stopBound < (steps.map SchoofSourceCRT.Residue.ell).prod)
    (lower : -(stopBound : Int) ≤ actual) (upper : actual ≤ stopBound)
    (accepted : actual.natAbs ≤ checkBound) :
    (recover steps stopBound checkBound).result = some actual ∧
      (recover steps stopBound checkBound).work ≤ budget steps stopBound checkBound := by
  exact ⟨(recover_eq_source steps stopBound checkBound).trans
    (SchoofSourceCRT.recover_bounded_trace actual steps stopBound checkBound valid wide lower upper accepted),
    recover_cost_bound steps stopBound checkBound⟩

end Cryptopals.SchoofCrtRecoveryWork
