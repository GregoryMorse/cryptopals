import SEAAtkinDegreePreludeWork
import SEAAtkinDegreeCacheMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The initial fixed-root gate uses the actual freshly computed seed,
while its retained runtime supplies the invariant of the later order scan. -/
namespace Cryptopals.SEAAtkinDegreePreludeMeaning

open SchoofIntBridge SEAAtkinDegreeInput SEAAtkinDegreeCacheMeaning

attribute [local irreducible] SEAAtkinDegreeFixedWork.compute SEAAtkinFrobeniusSeedWork.compute

theorem correct (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    Correct p input.cells.dropLast (SEAAtkinDegreePreludeWork.compute host p ell input level shape).state :=
  seed_correct host p ell input level shape

theorem passed_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (level : 1≤ell) (shape : Shape p ell input) :
    (SEAAtkinDegreePreludeWork.compute host p ell input level shape).passed=true ↔
      (sourceMonicGcd p input.cells (sourceIntegerAdd p (SEAAtkinSourceCache.sourceTower p input.cells.dropLast 0)
        (sourceIntegerNeg p [0,1]))).length=1 := by
  change (SEAAtkinDegreeFixedWork.compute host p ell input shape
    (SEAAtkinFrobeniusSeedWork.compute host p (quotient p ell input level shape)).state.powers[0]!).passed=true ↔ _
  rw [SEAAtkinDegreeFixedWork.passed_iff,seed_value host p ell input level shape]

end Cryptopals.SEAAtkinDegreePreludeMeaning
