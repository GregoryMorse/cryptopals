import SEAEntryByteWork

set_option autoImplicit false
set_option Elab.async false

/-! The actual bounded manual sampler: decode a fresh word, mask by the
power-of-two range, and stop at the first value below the bound. Arbitrary
raw byte tables include all rejection/exhaustion cases. No uniformity or
successful-sampling premise enters the arithmetic price. -/
namespace Cryptopals.SEAEntrySamplerWork

open SchoofCrtStepWork

abbrev Words := Nat → List SEAEntryByteWork.Byte

def width (bound : Nat) : Nat := (bound.size + 7) / 8
def range (bound : Nat) : Nat := 2^bound.size
def bits (bound limit : Nat) : Nat := bound.size + (range bound).size + 8 * width bound + limit.size + 32

structure Report where
  value : Option Nat
  draws : Nat
  work : Nat

def rowCost (bound limit index raw value : Nat) : Nat :=
  charge raw (range bound) + charge value bound + charge index limit + charge index 1 + 12

def loop (bound limit : Nat) : Nat → Words → Report
  | 0, _ => ⟨none, 0, 1⟩
  | fuel + 1, words =>
      let index := limit - (fuel + 1)
      let decoded := SEAEntryByteWork.compute (words index)
      let value := decoded.value % range bound
      let paid := decoded.work + rowCost bound limit index decoded.value value
      if value < bound then ⟨some value, 1, paid + 1⟩ else
        let later := loop bound limit fuel words
        ⟨later.value, later.draws + 1, paid + later.work + 2⟩

def prepareCost (bound : Nat) : Nat :=
  charge bound 0 + charge bound.size 7 + charge (bound.size + 7 : Nat) 8 +
    charge 2 bound.size + (bound.size + 1)^2 + 12

def compute (bound limit : Nat) (words : Words) : Report :=
  if bound = 0 then ⟨none, 0, charge bound 0 + 2⟩ else
    let result := loop bound limit limit words
    {result with work := result.work + prepareCost bound}

def rowBudget (bound limit : Nat) : Nat :=
  SEAEntryByteWork.budget (width bound) + 4 * (2 * bits bound limit + 1)^2 + 15

def budget (bound limit : Nat) : Nat :=
  limit * rowBudget bound limit + 1 + prepareCost bound + charge bound 0 + 2

theorem index_bound (limit fuel : Nat) : limit - (fuel + 1) ≤ limit := Nat.sub_le _ _

theorem row_cost (bound limit index raw value : Nat)
    (indexBound : index ≤ limit) (rawBits : raw.size ≤ 8 * width bound)
    (valueBound : value ≤ raw) :
    rowCost bound limit index raw value ≤ 4 * (2 * bits bound limit + 1)^2 + 12 := by
  have indexBits := Nat.size_le_size indexBound
  have valueBits := (Nat.size_le_size valueBound).trans rawBits
  have rawCharge := charge_bound raw (range bound) (bits bound limit)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
  have valueCharge := charge_bound value bound (bits bound limit)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
  have indexCharge := charge_bound index limit (bits bound limit)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
  have incrementCharge := charge_bound index 1 (bits bound limit)
    (by simp only [Int.natAbs_natCast]; unfold bits; omega)
    (by change 1 ≤ bits bound limit; unfold bits; omega)
  unfold rowCost
  omega

theorem loop_draws (bound limit fuel : Nat) (words : Words) :
    (loop bound limit fuel words).draws ≤ fuel := by
  induction fuel with
  | zero => rfl
  | succ fuel ih => rw [loop]; split <;> dsimp only <;> omega

theorem loop_none_draws (bound limit fuel : Nat) (words : Words)
    (exhausted : (loop bound limit fuel words).value = none) :
    (loop bound limit fuel words).draws = fuel := by
  induction fuel with
  | zero => rfl
  | succ fuel ih =>
      rw [loop] at exhausted ⊢
      split at exhausted
      · cases exhausted
      · rename_i rejected
        simp only [rejected, ite_false]
        dsimp only at exhausted ⊢
        rw [ih exhausted]

theorem loop_some_range (bound limit fuel : Nat) (words : Words) (value : Nat)
    (returned : (loop bound limit fuel words).value = some value) : value < bound := by
  induction fuel with
  | zero => cases returned
  | succ fuel ih =>
      rw [loop] at returned
      split at returned
      · exact Option.some.inj returned ▸ by assumption
      · exact ih returned

theorem loop_complete_cost (bound limit fuel : Nat) (words : Words)
    (wordWidth : ∀ index, (words index).length = width bound) :
    (loop bound limit fuel words).work ≤ fuel * rowBudget bound limit + 1 := by
  induction fuel with
  | zero => simp [loop]
  | succ fuel ih =>
      have decoded := SEAEntryByteWork.complete_cost (words (limit - (fuel + 1)))
      rw [wordWidth] at decoded
      have rawBits := SEAEntryByteWork.compute_bits (words (limit - (fuel + 1)))
      rw [wordWidth] at rawBits
      have row := row_cost bound limit (limit - (fuel + 1))
        (SEAEntryByteWork.compute (words (limit - (fuel + 1)))).value
        ((SEAEntryByteWork.compute (words (limit - (fuel + 1)))).value % range bound)
        (index_bound limit fuel) rawBits (Nat.mod_le _ _)
      rw [loop]
      split <;> dsimp only <;> unfold rowBudget at ih ⊢ <;>
        simp only [Nat.add_mul, Nat.one_mul] <;> omega

theorem compute_draws (bound limit : Nat) (words : Words) :
    (compute bound limit words).draws ≤ limit := by
  unfold compute
  split
  · dsimp only; omega
  · exact loop_draws bound limit limit words

theorem compute_some_range (bound limit : Nat) (words : Words) (value : Nat)
    (returned : (compute bound limit words).value = some value) : value < bound := by
  unfold compute at returned
  split at returned
  · cases returned
  · exact loop_some_range bound limit limit words value returned

theorem complete_cost (bound limit : Nat) (words : Words)
    (wordWidth : ∀ index, (words index).length = width bound) :
    (compute bound limit words).work ≤ budget bound limit := by
  have all := loop_complete_cost bound limit limit words wordWidth
  unfold compute budget
  split <;> dsimp only <;> omega

end Cryptopals.SEAEntrySamplerWork
