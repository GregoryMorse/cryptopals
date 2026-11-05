import SEAAtkinDegreeProperWork
import SEAAtkinDegreeCacheMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The actual early proper-suborder loop is exactly the universal
source-array gcd guard. A failed head preserves the reached cache and
rejects immediately; no later divisor is evaluated. -/
namespace Cryptopals.SEAAtkinDegreeProperMeaning

open SchoofIntBridge SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork SEAAtkinDegreeCacheMeaning

def Guard (p : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p) (order divisor : Nat) : Prop :=
  (sourceMonicGcd p input.cells (sourceIntegerAdd p (SEAAtkinSourceCache.sourcePower p input.cells.dropLast (order/divisor))
    (sourceIntegerNeg p [0,1]))).length=1

theorem correct (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order : Nat) (divisors : List Nat) (state : Runtime)
    (valid : Correct p input.cells.dropLast state) :
    Correct p input.cells.dropLast (SEAAtkinDegreeProperWork.scan host p ell input level shape order divisors state).state ∧
      ((SEAAtkinDegreeProperWork.scan host p ell input level shape order divisors state).passed=true ↔
        ∀ q∈divisors,Guard p input order q) := by
  induction divisors generalizing state with
  | nil => exact ⟨valid,by simp [SEAAtkinDegreeProperWork.scan]⟩
  | cons divisor rest ih =>
      let power := SEAAtkinDegreeCacheWork.call host p ell input level shape (order/divisor) state
      let fixed := SEAAtkinDegreeFixedWork.compute host p ell input shape power.value
      have first := call_correct host p ell input level shape (order/divisor) state valid
      have head : fixed.passed=true ↔ Guard p input order divisor := by
        change (SEAAtkinDegreeFixedWork.compute host p ell input shape power.value).passed=true ↔ _
        rw [SEAAtkinDegreeFixedWork.passed_iff,first.2]
        rfl
      have later := ih power.state first.1
      rw [SEAAtkinDegreeProperWork.scan]
      split
      · rename_i accepted
        refine ⟨later.1,?_⟩
        constructor
        · intro passed q member
          rcases List.mem_cons.mp member with same | tail
          · subst q; exact head.mp accepted
          · exact later.2.mp passed q tail
        · intro all
          exact later.2.mpr (fun q member => all q (List.mem_cons_of_mem divisor member))
      · rename_i rejected
        refine ⟨first.1,?_⟩
        constructor
        · intro impossible; cases impossible
        · intro all
          exact False.elim (rejected (head.mpr (all divisor List.mem_cons_self)))

end Cryptopals.SEAAtkinDegreeProperMeaning
