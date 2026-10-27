import SchoofFreshOddResidueWork
import SchoofCrtRecoveryWork
import SchoofGeneralSource

set_option autoImplicit false

/-! A supplied auxiliary-prime prefix through generated fresh residues
and computed manual CRT. The program receives no trace or residue list.
The arithmetic allowance depends on actual selected primes and the curve
input height; all inverse work and returned residue ranges are derived.
Prime selection, field validation, root policies and SEA are later gates. -/
namespace Cryptopals.SchoofFreshResidueCollection

open SchoofFreshPrimeContext SchoofPartialRetryWork SchoofGeneratedRetryWork
open SchoofGeneralFrobenius SchoofPrimeResidue SchoofSourceCRT

structure Curve (p height : Nat) [Fact (Nat.Prime p)] where
  csharp : Bool
  a : Int
  b : Int
  large : 3 < p
  within : p < 2^height
  aBound : a.natAbs.size ≤ height
  bBound : b.natAbs.size ≤ height

variable {p height : Nat} [Fact (Nat.Prime p)]

def parameters (curve : Curve p height) (step : Auxiliary p) : Parameters p height where
  csharp := curve.csharp
  a := curve.a
  b := curve.b
  large := curve.large
  within := curve.within
  aBound := curve.aBound
  bBound := curve.bBound
  index := step.ell
  indexLarge := by have := step.positive; change 2<2*step.m+1; omega
  indexOdd := by change (2*step.m+1)%2=1; omega
  indexPrime := step.prime
  indexPrimeToField := step.primeToField

structure Report where
  result : Option (List Residue)
  work : Nat
  retained : Nat

variable (curve : Curve p height)
variable [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic]

instance parameters_isElliptic (step : Auxiliary p) :
    (QuadraticTwistCount.shortCurve ((parameters curve step).a : ZMod p)
      ((parameters curve step).b : ZMod p)).IsElliptic := by
  change (QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic
  infer_instance

noncomputable def collect : List (Auxiliary p) → Report
  | [] => ⟨some [],1,0⟩
  | step::rest =>
      let args := parameters curve step
      let run := SchoofFreshOddResidueWork.execute args
      let cost := SchoofFreshOddResidueWork.cost args
      let retained := SchoofPartialRetryWork.retained nodePotential run.tree
      match run.answer with
      | none => ⟨none,cost+1,retained⟩
      | some value =>
          let later := collect rest
          ⟨later.result.map (fun tail => ⟨step.ell,value⟩::tail),cost+later.work+3,retained+later.retained⟩

noncomputable def budget (steps : List (Auxiliary p)) : Nat :=
  (steps.map (fun step => SchoofFreshOddResidueWork.budget (parameters curve step)+3)).sum+1

theorem complete_cost (steps : List (Auxiliary p)) :
    (collect curve steps).work+(collect curve steps).retained≤budget curve steps := by
  induction steps with
  | nil => simp only [collect,budget,List.map_nil,List.sum_nil]; omega
  | cons step rest ih =>
      have paid := SchoofFreshOddResidueWork.complete_cost (parameters curve step)
      unfold collect
      dsimp only
      split
      · unfold budget
        simp only [List.map_cons,List.sum_cons]
        omega
      · change SchoofFreshOddResidueWork.cost (parameters curve step)+(collect curve rest).work+3+
          (retained nodePotential (SchoofFreshOddResidueWork.execute (parameters curve step)).tree+
            (collect curve rest).retained)≤_
        unfold budget at ih ⊢
        simp only [List.map_cons,List.sum_cons]
        omega

noncomputable def expected (steps : List (Auxiliary p)) : List Residue :=
  steps.map (fun step => ⟨step.ell,(actualTrace p curve.a curve.b%(step.ell : Int)).toNat⟩)

theorem collected_values (steps : List (Auxiliary p)) :
    (collect curve steps).result=some (expected curve steps) := by
  induction steps with
  | nil => rfl
  | cons step rest ih =>
      have returned := SchoofFreshOddResidueWork.exact_residue (parameters curve step)
      change (SchoofFreshOddResidueWork.execute (parameters curve step)).answer=
        some ((actualTrace p curve.a curve.b%(step.ell : Int)).toNat) at returned
      simp only [collect,returned,ih,Option.map_some,expected,List.map_cons]

omit [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic] in
theorem collected_moduli (steps : List (Auxiliary p)) :
    (expected curve steps).map Residue.ell=steps.map Auxiliary.ell := by
  simp only [expected,List.map_map,Function.comp_def]

omit [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic] in
theorem range_checked (steps : List (Auxiliary p)) :
    ∀ step∈expected curve steps, step.value<step.ell := by
  intro value member
  obtain ⟨step,_,same⟩ := List.mem_map.mp member
  cases same
  have positive : (0 : Int)<step.ell := by have := step.positive; simp only [Auxiliary.ell]; omega
  have bound := Int.emod_lt_of_pos (actualTrace p curve.a curve.b) positive
  dsimp only
  omega

omit [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic] in
theorem valid_residues (steps : List (Auxiliary p)) (modulus : Nat)
    (coprime : SchoofGeneralSource.CoprimePrefix steps modulus) :
    ValidResidues (actualTrace p curve.a curve.b) (expected curve steps) modulus := by
  induction steps generalizing modulus with
  | nil => trivial
  | cons step rest ih =>
      have positive : (0 : Int)<step.ell := by have := step.positive; simp only [Auxiliary.ell]; omega
      have nonnegative := Int.emod_nonneg (actualTrace p curve.a curve.b) (ne_of_gt positive)
      have bound := Int.emod_lt_of_pos (actualTrace p curve.a curve.b) positive
      exact ⟨step.prime,coprime.1,by dsimp only; omega,(Int.toNat_of_nonneg nonnegative).symm,
        ih (modulus*step.ell) coprime.2⟩

theorem source_erasure (steps : List (Auxiliary p)) [DecidableEq (AlgebraicClosure (ZMod p))] :
    (collect curve steps).result=
      SchoofGeneralSource.collect (K := AlgebraicClosure (ZMod p))
        (if curve.csharp then .csharp else .python) p curve.a curve.b curve.large steps := by
  classical
  induction steps with
  | nil => rfl
  | cons step rest ih =>
      obtain ⟨attempts,tests,returned,_,_⟩ := SchoofPrimeResidue.residue_correct
        (K := AlgebraicClosure (ZMod p)) (if curve.csharp then .csharp else .python)
        p curve.a curve.b curve.large step
      have generated := SchoofFreshOddResidueWork.exact_residue (parameters curve step)
      change (SchoofFreshOddResidueWork.execute (parameters curve step)).answer=
        some ((actualTrace p curve.a curve.b%(step.ell : Int)).toNat) at generated
      simp only [collect,generated,SchoofGeneralSource.collect,returned,← ih]
      cases (collect curve rest).result <;> rfl

structure Recovery where
  result : Option Int
  work : Nat

noncomputable def recover (steps : List (Auxiliary p)) (stopBound checkBound : Nat) : Recovery :=
  let residues := collect curve steps
  match residues.result with
  | none => ⟨none,residues.work+1⟩
  | some values =>
      let result := SchoofCrtRecoveryWork.recover values stopBound checkBound
      ⟨result.result,residues.work+result.work+1⟩

noncomputable def recoveryBudget (steps : List (Auxiliary p)) (stopBound checkBound : Nat) : Nat :=
  budget curve steps+SchoofCrtLoopWork.moduliBudget (steps.map Auxiliary.ell) 1+
    SchoofCrtRecoveryWork.finishBudget (1+(steps.map (fun step => step.ell.size)).sum)
      stopBound.size checkBound.size+2

theorem recovery_cost (steps : List (Auxiliary p)) (stopBound checkBound : Nat) :
    (recover curve steps stopBound checkBound).work≤recoveryBudget curve steps stopBound checkBound := by
  have generated := complete_cost curve steps
  have recovered := SchoofCrtRecoveryWork.recover_cost_bound (expected curve steps) stopBound checkBound
  have moduli := SchoofCrtLoopWork.range_checked_budget (expected curve steps) 1 (range_checked curve steps)
  rw [collected_moduli] at moduli
  have sizes : SchoofCrtLoopWork.sizes (expected curve steps)=(steps.map (fun step => step.ell.size)).sum := by
    simp only [SchoofCrtLoopWork.sizes,expected,List.map_map,Function.comp_def]
  unfold SchoofCrtRecoveryWork.budget at recovered
  rw [sizes] at recovered
  unfold recover
  dsimp only
  rw [collected_values]
  change (collect curve steps).work+(SchoofCrtRecoveryWork.recover (expected curve steps) stopBound checkBound).work+1≤_
  unfold recoveryBudget
  omega

theorem recovers_actual_trace (steps : List (Auxiliary p)) (stopBound checkBound : Nat)
    (coprime : SchoofGeneralSource.CoprimePrefix steps 1)
    (wide : 2*stopBound<(steps.map Auxiliary.ell).prod)
    (lower : -(stopBound : Int)≤actualTrace p curve.a curve.b)
    (upper : actualTrace p curve.a curve.b≤stopBound)
    (accepted : (actualTrace p curve.a curve.b).natAbs≤checkBound) :
    (recover curve steps stopBound checkBound).result=some (actualTrace p curve.a curve.b) ∧
      (recover curve steps stopBound checkBound).work≤recoveryBudget curve steps stopBound checkBound := by
  have recovered := SchoofCrtRecoveryWork.recovers_bounded_trace (actualTrace p curve.a curve.b)
    (expected curve steps) stopBound checkBound (valid_residues curve steps 1 coprime)
    (by rwa [collected_moduli]) lower upper accepted
  refine ⟨?_,recovery_cost curve steps stopBound checkBound⟩
  unfold recover
  dsimp only
  rw [collected_values]
  exact recovered.1

end Cryptopals.SchoofFreshResidueCollection
