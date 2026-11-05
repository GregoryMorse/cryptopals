import SEAAtkinDegreeCacheDomain
import SEAAtkinFrobeniusScanBounds

set_option autoImplicit false
set_option Elab.async false

/-! Original-degree cache envelope for each actually reached order or
proper-suborder call. Extensions are kept separate so their potential
can telescope through the entire equal-degree routine. -/
namespace Cryptopals.SEAAtkinDegreeCacheWork

open SchoofSignedProductWork SEAAtkinDegreeInput SEAAtkinFrobeniusSeedWork

def cap (ell : Nat) : Nat := (ell+1).size
def growthBudget (host : Bool) (p ell : Nat) : Nat := SEAAtkinFrobeniusStepWork.growthBudget host p (ell+1) (cap ell)
def callBudget (host : Bool) (p ell : Nat) : Nat := cap ell*
  (SEAAtkinFrobeniusStepWork.selectionBudget host p (ell+1) (cap ell)+SEAAtkinFrobeniusScanBounds.roundBudget (cap ell))+1

noncomputable def call (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (state : Runtime) : SEAAtkinFrobeniusScanWork.Report :=
  SEAAtkinFrobeniusScanWork.scan host p (quotient p ell input level shape) 0 iterations x state

theorem cap_positive (ell : Nat) : 0<cap ell := Nat.size_pos.mpr (by omega)

theorem length_exact (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (state : Runtime) :
    (call host p ell input level shape iterations state).state.powers.length=max state.powers.length iterations.size := by
  simpa only [call,Nat.zero_add] using SEAAtkinFrobeniusScanWork.length_max host p (quotient p ell input level shape)
    0 iterations x state (Nat.zero_le _)

theorem extensions_balance (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (state : Runtime) :
    (call host p ell input level shape iterations state).state.powers.length=
      state.powers.length+(call host p ell input level shape iterations state).extensions :=
  SEAAtkinFrobeniusScanWork.extensions_balance host p (quotient p ell input level shape) 0 iterations x state

theorem normalized (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (state : Runtime) :
    SchoofIntBridge.normalizeFieldArray p (call host p ell input level shape iterations state).value=
      (call host p ell input level shape iterations state).value :=
  SEAAtkinDegreeCacheDomain.call_normalized host p (quotient p ell input level shape) iterations state

theorem canonical (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (state : Runtime) :
    SchoofCanonicalCoefficients.Canonical p (call host p ell input level shape iterations state).value :=
  SEAAtkinDegreeCacheDomain.call_canonical host p (quotient p ell input level shape) iterations state

theorem closed (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : SEAAtkinDegreeInput.Input p)
    (level : 1≤ell) (shape : Shape p ell input) (iterations : Nat) (within : iterations≤ell+1) (state : Runtime)
    (safe : BoundedRuntime p (ell+1) state) (length : state.powers.length≤cap ell) :
    Bounded p.size (ell+1) (call host p ell input level shape iterations state).value ∧
      BoundedRuntime p (ell+1) (call host p ell input level shape iterations state).state ∧
        (call host p ell input level shape iterations state).state.powers.length≤cap ell ∧
          (call host p ell input level shape iterations state).cost≤
            (call host p ell input level shape iterations state).extensions*growthBudget host p ell+callBudget host p ell := by
  let q := quotient p ell input level shape
  have qlength : q.initial.length=ell+1 := quotient_length p ell input level shape
  have exponentBound : iterations.size≤cap ell := Nat.size_le_size within
  have actual := SEAAtkinFrobeniusScanBounds.closed host p (cap ell) q 0 iterations x state (Nat.zero_le _) length
    (by simpa only [Nat.zero_add] using exponentBound) (x_bound p _ q.large) (by simpa only [qlength] using safe)
  have valueBound : Bounded p.size (ell+1) (call host p ell input level shape iterations state).value := by
    simpa only [qlength] using actual.1
  have stateBound : BoundedRuntime p (ell+1) (call host p ell input level shape iterations state).state := by
    simpa only [qlength] using actual.2.1
  have finalLength : (call host p ell input level shape iterations state).state.powers.length≤cap ell := by
    rw [length_exact]
    exact max_le length exponentBound
  refine ⟨valueBound,stateBound,finalLength,?_⟩
  let result := call host p ell input level shape iterations state
  have price : result.cost≤result.extensions*growthBudget host p ell+
      result.selected*SEAAtkinFrobeniusStepWork.selectionBudget host p (ell+1) (cap ell)+
        iterations.size*SEAAtkinFrobeniusScanBounds.roundBudget (cap ell)+1 := by
    simpa only [qlength] using actual.2.2
  have selected : result.selected≤cap ell :=
    (SEAAtkinFrobeniusScanWork.selected_exact host p q 0 iterations x state).le.trans
      ((SchoofBinaryPowerWork.ones_bound iterations).trans exponentBound)
  have choices := Nat.mul_le_mul_right (SEAAtkinFrobeniusStepWork.selectionBudget host p (ell+1) (cap ell)) selected
  have rounds := Nat.mul_le_mul_right (SEAAtkinFrobeniusScanBounds.roundBudget (cap ell)) exponentBound
  change result.cost≤result.extensions*growthBudget host p ell+callBudget host p ell
  unfold callBudget
  rw [Nat.mul_add]
  omega

end Cryptopals.SEAAtkinDegreeCacheWork
