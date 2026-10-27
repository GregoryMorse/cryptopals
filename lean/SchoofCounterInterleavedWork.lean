import SchoofCounterResidueWork
import SchoofCrtRecoveryWork

set_option autoImplicit false

/-! Source-order generation, callback emission and computed manual CRT.
Each actual residue is generated before its inverse/update, and emission
precedes a failing inverse. Every reached generation/CRT prefix and saved
retry potential is charged. Pure collection and CRT erasure are proved;
no supplied residue, successful inverse or per-call cost is assumed. -/
namespace Cryptopals.SchoofCounterInterleavedWork

open SchoofFreshResidueCollection (Curve)
open SchoofCounterResidueWork SchoofSourceCRT
open SchoofGeneralFrobenius SchoofCrtStepWork

variable {p height : Nat} [Fact (Nat.Prime p)]
variable (curve : Curve p height)
variable [(QuadraticTwistCount.shortCurve (curve.a : ZMod p) (curve.b : ZMod p)).IsElliptic]

structure Report where
  result : Option (Nat×Nat)
  emitted : List Residue
  work : Nat
  retained : Nat

noncomputable def run : List (Step p) → Nat → Nat → Report
  | [],trace,modulus => ⟨some (trace,modulus),[],1,0⟩
  | step::rest,trace,modulus =>
      let computed := compute curve step
      match computed.result with
      | none => ⟨none,[],computed.work+1,computed.retained⟩
      | some value =>
          let residue : Residue := ⟨ell step,value⟩
          let guarded := computed.work+SchoofCrtLoopWork.guardCost residue
          if value<ell step then
            let paid := guarded+EuclidInverseWork.wrapperCost modulus (ell step)
            match SchoofCrtInverseWork.inverse modulus (ell step) with
            | none => ⟨none,[residue],paid+4,computed.retained⟩
            | some inverse =>
                let next := (numerator trace modulus (ell step) value inverse).toNat
                let later := run rest next (modulus*ell step)
                ⟨later.result,residue::later.emitted,
                  paid+arithmeticCost trace modulus (ell step) value inverse+later.work+11,
                  computed.retained+later.retained⟩
          else ⟨none,[],guarded+1,computed.retained⟩

noncomputable def values (steps : List (Step p)) : List Residue := steps.map (expected curve)

noncomputable def budget (steps : List (Step p)) (bits : Nat) : Nat :=
  (steps.map (fun step => SchoofCounterResidueWork.budget curve step+3)).sum+
    SchoofCrtLoopWork.moduliBudget (steps.map ell) bits

theorem result_erasure (steps : List (Step p)) (trace modulus : Nat) :
    (run curve steps trace modulus).result=(SchoofCrtLoopWork.run (values curve steps) trace modulus).result := by
  induction steps generalizing trace modulus with
  | nil => rfl
  | cons step rest ih =>
      have ranged := residue_range curve step
      simp only [run,exact_residue,values,List.map_cons,expected,SchoofCrtLoopWork.run,ranged,↓reduceIte]
      cases SchoofCrtInverseWork.inverse modulus (ell step) with
      | none => rfl
      | some inverse => exact ih _ _

theorem complete_cost (steps : List (Step p)) (trace modulus bits : Nat)
    (ht : trace<modulus) (hm : modulus.size≤bits) :
    (run curve steps trace modulus).work+(run curve steps trace modulus).retained≤budget curve steps bits := by
  induction steps generalizing trace modulus bits with
  | nil => exact Nat.le_refl _
  | cons step rest ih =>
      have generated := SchoofCounterResidueWork.complete_cost curve step
      have ranged := residue_range curve step
      let value := (actualTrace p curve.a curve.b%(ell step : Int)).toNat
      have positive := ell_positive step
      have valueBits := Nat.size_le_size (Nat.le_of_lt ranged)
      have guarded := SchoofCrtInverseWork.mixed_division_charge value (ell step)
        (ell step).size (ell step).size valueBits (Nat.le_refl _)
      have inverted := SchoofCrtInverseWork.wrapper_cost_bound modulus (ell step) bits (ell step).size
        positive hm (Nat.le_refl _)
      rw [run]
      dsimp only
      rw [exact_residue]
      dsimp only
      rw [ite_eq_left ranged]
      cases returned : SchoofCrtInverseWork.inverse modulus (ell step) with
      | none =>
          unfold budget SchoofCrtLoopWork.moduliBudget
          simp only [List.map_cons,List.sum_cons]
          change (compute curve step).work+SchoofCrtLoopWork.guardCost ⟨ell step,value⟩+
            EuclidInverseWork.wrapperCost modulus (ell step)+4+(compute curve step).retained≤_
          unfold SchoofCrtLoopWork.guardCost
          have equal : (ell step).size+(ell step).size+1=2*(ell step).size+1 := by omega
          rw [equal] at guarded
          dsimp only [value] at *
          omega
      | some inverse =>
          have canonical := SchoofCrtInverseWork.returned_canonical modulus (ell step) positive inverse returned
          have arithmetic := arithmetic_cost_bound trace modulus (ell step) value inverse ht positive ranged canonical
            bits (ell step).size hm (Nat.le_refl _)
          have next := SchoofCrtLoopWork.next_canonical trace modulus (ell step) value inverse ht positive
          have product := product_bits modulus (ell step) bits (ell step).size hm (Nat.le_refl _)
          have later := ih _ _ _ next product
          change (compute curve step).work+SchoofCrtLoopWork.guardCost ⟨ell step,value⟩+
            EuclidInverseWork.wrapperCost modulus (ell step)+arithmeticCost trace modulus (ell step) value inverse+
            (run curve rest _ _).work+11+((compute curve step).retained+(run curve rest _ _).retained)≤_
          unfold budget at later ⊢
          simp only [List.map_cons,List.sum_cons,SchoofCrtLoopWork.moduliBudget]
          unfold SchoofCrtLoopWork.guardCost
          have equal : (ell step).size+(ell step).size+1=2*(ell step).size+1 := by omega
          rw [equal] at guarded
          dsimp only [value] at *
          omega

theorem emitted_complete (steps : List (Step p)) (trace modulus : Nat) (state : Nat×Nat)
    (returned : (run curve steps trace modulus).result=some state) :
    (run curve steps trace modulus).emitted=values curve steps := by
  induction steps generalizing trace modulus with
  | nil => rfl
  | cons step rest ih =>
      have ranged := residue_range curve step
      rw [run] at returned ⊢
      dsimp only at returned ⊢
      rw [exact_residue] at returned ⊢
      dsimp only at returned ⊢
      rw [ite_eq_left ranged] at returned ⊢
      cases inverse : SchoofCrtInverseWork.inverse modulus (ell step) with
      | none => simp only [inverse] at returned; contradiction
      | some value =>
          simp only [inverse] at returned ⊢
          have later := ih _ _ returned
          exact congrArg (expected curve step::·) later

theorem output_bounds (steps : List (Step p)) (trace modulus bits : Nat)
    (ht : trace<modulus) (hm : modulus.size≤bits) (state : Nat×Nat)
    (returned : (run curve steps trace modulus).result=some state) :
    state.1<state.2 ∧ state.1.size≤bits+(steps.map (fun step => (ell step).size)).sum ∧
      state.2.size≤bits+(steps.map (fun step => (ell step).size)).sum := by
  rw [result_erasure] at returned
  have bounded := SchoofCrtLoopWork.run_output_bounds (values curve steps) trace modulus bits ht hm state returned
  simpa only [values,expected,SchoofCrtLoopWork.sizes,List.map_map,Function.comp_def] using bounded

theorem output_modulus (steps : List (Step p)) (trace modulus : Nat) (state : Nat×Nat)
    (returned : (run curve steps trace modulus).result=some state) : state.2=modulus*(steps.map ell).prod := by
  rw [result_erasure] at returned
  simpa only [values,expected,List.map_map,Function.comp_def] using
    SchoofCrtLoopWork.run_modulus (values curve steps) trace modulus state returned

def callbacks (enabled : Bool) (report : Report) : List Residue := if enabled then report.emitted else []

theorem callback_count (enabled : Bool) (report : Report) :
    (callbacks enabled report).length=if enabled then report.emitted.length else 0 := by
  cases enabled <;> rfl

theorem complete_callback_count (enabled : Bool) (steps : List (Step p)) (trace modulus : Nat) (state : Nat×Nat)
    (returned : (run curve steps trace modulus).result=some state) :
    (callbacks enabled (run curve steps trace modulus)).length=if enabled then steps.length else 0 := by
  rw [callback_count,emitted_complete curve steps trace modulus state returned]
  simp only [values,List.length_map]

structure Recovery where
  result : Option Int
  work : Nat
  retained : Nat
  emitted : List Residue

noncomputable def recover (steps : List (Step p)) (bound check : Nat) : Recovery :=
  let result := run curve steps 0 1
  match result.result with
  | none => ⟨none,result.work+1,result.retained,result.emitted⟩
  | some state => ⟨SchoofCrtRecoveryWork.finish state bound check,
      result.work+SchoofCrtRecoveryWork.finishCost state bound check+1,result.retained,result.emitted⟩

noncomputable def recoveryBudget (steps : List (Step p)) (bound check : Nat) : Nat :=
  budget curve steps 1+SchoofCrtRecoveryWork.finishBudget
    (1+(steps.map (fun step => (ell step).size)).sum) bound.size check.size+1

theorem recover_erasure (steps : List (Step p)) (bound check : Nat) :
    (recover curve steps bound check).result=(SchoofCrtRecoveryWork.recover (values curve steps) bound check).result := by
  have reference := result_erasure curve steps 0 1
  unfold recover SchoofCrtRecoveryWork.recover
  dsimp only
  rw [← reference]
  cases (run curve steps 0 1).result <;> rfl

theorem recover_cost (steps : List (Step p)) (bound check : Nat) :
    (recover curve steps bound check).work+(recover curve steps bound check).retained≤recoveryBudget curve steps bound check := by
  have generated := complete_cost curve steps 0 1 1 (by decide) (by decide)
  unfold recover
  dsimp only
  cases returned : (run curve steps 0 1).result with
  | none =>
      change (run curve steps 0 1).work+1+(run curve steps 0 1).retained≤_
      unfold recoveryBudget
      omega
  | some state =>
      have bounded := output_bounds curve steps 0 1 1 (by decide) (by decide) state returned
      have finishing := SchoofCrtRecoveryWork.finish_cost_bound state bound check
        (1+(steps.map (fun step => (ell step).size)).sum) bound.size check.size bounded.1 bounded.2.2
        (Nat.le_refl _) (Nat.le_refl _)
      change (run curve steps 0 1).work+SchoofCrtRecoveryWork.finishCost state bound check+1+
        (run curve steps 0 1).retained≤_
      unfold recoveryBudget
      omega

theorem recovers_actual (steps : List (Step p)) (bound check : Nat) (coprime : CoprimePrefix steps 1)
    (wide : 2*bound<(steps.map ell).prod)
    (lower : -(bound : Int)≤actualTrace p curve.a curve.b) (upper : actualTrace p curve.a curve.b≤bound)
    (accepted : (actualTrace p curve.a curve.b).natAbs≤check) :
    (recover curve steps bound check).result=some (actualTrace p curve.a curve.b) := by
  have valid := valid_residues curve steps 1 coprime
  have actual := SchoofCrtRecoveryWork.recovers_bounded_trace (actualTrace p curve.a curve.b)
    (values curve steps) bound check valid (by simpa only [values,expected,List.map_map,Function.comp_def] using wide)
    lower upper accepted
  exact (recover_erasure curve steps bound check).trans actual.1

end Cryptopals.SchoofCounterInterleavedWork
