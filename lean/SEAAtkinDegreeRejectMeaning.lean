import SEAAtkinDegreeMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Mathematical meanings of actual rejecting gcds. The squarefree gate
is exact; the initial gate rules out uniform degrees >=2; a reached
failed proper-suborder gate rules out every later uniform degree. -/
namespace Cryptopals.SEAAtkinDegreeRejectMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SEAAtkinDegreeInput
open SEAAtkinDegreeCacheMeaning SEAAtkinFrobeniusSeedWork

theorem squarefree_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (shape : Shape p ell input) :
    (SEAAtkinDegreeSquarefreeWork.compute host p ell input shape).passed=true ↔
      (fromCoefficients (castCoefficients p input.cells)).Separable := by
  rw [SEAAtkinDegreeSquarefreeWork.passed_iff,SEAAtkinGcdCheck.source_gcd_length_one_iff_coprime,
    SchoofIntegerCertificate.integerDerivative_correct,EuclideanDomain.gcd_isUnit_iff]
  exact (separable_def' _).symm

theorem failed_proper_witness (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order : Nat) (divisors : List Nat) (state : Runtime)
    (correct : Correct p input.cells.dropLast state)
    (failed : (SEAAtkinDegreeProperWork.scan host p ell input level shape order divisors state).passed=false) :
    ∃ q∈divisors,¬SEAAtkinDegreeProperMeaning.Guard p input order q := by
  classical
  have denied : ¬∀ q∈divisors,SEAAtkinDegreeProperMeaning.Guard p input order q := by
    intro all
    have yes := (SEAAtkinDegreeProperMeaning.correct host p ell input level shape order divisors state correct).2.mpr all
    rw [failed] at yes
    cases yes
  push Not at denied
  exact denied

theorem failed_initial_excludes_equal_degree (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (degree : Nat) (large : 2≤degree)
    (failed : (SEAAtkinDegreePreludeWork.compute host p ell input level shape).passed=false)
    (uniform : ∀ factor : (ZMod p)[X],Irreducible factor→factor∣fromCoefficients (castCoefficients p input.cells)→factor.natDegree=degree) : False := by
  have denied : (sourceMonicGcd p input.cells
      (sourceIntegerAdd p (SEAAtkinSourceCache.sourceTower p input.cells.dropLast 0) (sourceIntegerNeg p [0,1]))).length≠1 := by
    intro one
    have yes := (SEAAtkinDegreePreludeMeaning.passed_iff host p ell input level shape).mpr one
    rw [failed] at yes
    cases yes
  have split : input.cells.dropLast++[1]=input.cells := (decomposition p ell input shape).symm
  apply SEAAtkinEarlyReject.failed_initial_seed_guard_excludes_equal_degree p input.cells.dropLast degree large
  · simpa only [split] using denied
  · simpa only [split] using uniform

theorem failed_proper_excludes_later_equal_degree (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (order degree : Nat) (positive : 0<order) (later : order≤degree)
    (state : Runtime) (correct : Correct p input.cells.dropLast state)
    (failed : (SEAAtkinDegreeProperWork.scan host p ell input level shape order
      (SEAAtkinDivisorPrograms.compute host order).factors state).passed=false)
    (uniform : ∀ factor : (ZMod p)[X],Irreducible factor→factor∣fromCoefficients (castCoefficients p input.cells)→factor.natDegree=degree) : False := by
  obtain ⟨q,member,denied⟩ := failed_proper_witness host p ell input level shape order _ state correct failed
  have prime := (SEAAtkinDivisorMeaning.membership host order q positive).mp member
  have split : input.cells.dropLast++[1]=input.cells := (decomposition p ell input shape).symm
  apply SEAAtkinEarlyReject.failed_source_length_excludes_later_equal_degree p input.cells.dropLast order degree q positive prime.1 prime.2 later
  · simpa only [split,SEAAtkinDegreeProperMeaning.Guard] using denied
  · simpa only [split] using uniform

end Cryptopals.SEAAtkinDegreeRejectMeaning
