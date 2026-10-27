import SchoofCounterInterleavedWork
import SchoofCounterSelectedWork
import SchoofElementaryBound

set_option autoImplicit false

/-! Complete classical arithmetic over a supplied certified candidate
stream: actual stopping controls, fresh two/odd calls, interleaved manual
CRT, source root lifetimes, final trace check and computed order. Search
bodies and arbitrary callback bodies remain separate, explicit sums.
Their parameter bounds and primality soundness are not hidden constants. -/
namespace Cryptopals.SchoofCounterBoundaryWork

open SchoofCounterSelectedWork SchoofCounterResidueWork SchoofGeneralFrobenius
open SchoofCrtStepWork

variable {p height : Nat} [Fact (Nat.Prime p)]

theorem field_bits (config : Configuration p height) : p.size≤height := Nat.size_le.mpr config.curve.within

theorem height_large (config : Configuration p height) : 2≤height := by
  by_contra small
  have upper := Nat.pow_le_pow_right (by decide : 1≤2) (show height≤1 by omega)
  have within := config.curve.within
  have large := config.curve.large
  norm_num at upper
  omega

def order (field : Nat) (trace : Int) : Int := (field : Int)+1-trace
def orderCost (field : Nat) (trace : Int) : Nat := charge field 1+charge ((field : Int)+1) trace+12
def orderBudget (bits : Nat) : Nat := 2*(2*(bits+5)+1)^2+12

theorem order_cost (field bits : Nat) (trace : Int) (hf : field.size≤bits) (ht : trace.natAbs.size≤bits+3) :
    orderCost field trace≤orderBudget bits := by
  have within := Nat.size_le.mp hf
  have positive := Nat.two_pow_pos bits
  have sum : (field+1).size≤bits+2 := by
    apply Nat.size_le.mpr
    rw [pow_add]
    norm_num
    nlinarith
  have first := charge_bound field 1 (bits+5)
    (by simpa only [Int.natAbs_natCast] using (show field.size≤bits+5 by omega))
    (by change 1≤bits+5; omega)
  have second := charge_bound ((field : Int)+1) trace (bits+5)
    (by simpa only [← Nat.cast_one (R := Int),← Nat.cast_add,Int.natAbs_natCast] using (show (field+1).size≤bits+5 by omega))
    (by omega)
  unfold orderCost orderBudget
  omega

theorem finish_accepted (state : Nat×Nat) (bound check : Nat) (trace : Int)
    (returned : SchoofCrtRecoveryWork.finish state bound check=some trace) : trace.natAbs≤check := by
  unfold SchoofCrtRecoveryWork.finish at returned
  split at returned
  · dsimp only at returned
    split at returned
    · rename_i accepted
      cases Option.some.inj returned
      exact accepted
    · contradiction
  · contradiction

structure Report where
  result : Option Int
  work : Nat
  retained : Nat
  rootCalls : Nat
  emitted : List SchoofSourceCRT.Residue
  searches : List Nat
  chosen : List Nat

variable (config : Configuration p height)
variable [(QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).IsElliptic]

noncomputable def count (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) : Report :=
  let first := SchoofCounterRootPolicyWork.begin (policy config) p
  let selected := selection config inputs
  let processed := SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1
  let common := first.work+selected.work+processed.work+20
  match processed.result with
  | none => ⟨none,common+1,processed.retained,first.rootCalls,processed.emitted,selected.searches,selected.chosen⟩
  | some state =>
      let last := SchoofCounterRootPolicyWork.finish (policy config) p first.storedRoot
      let paid := common+last.work+SchoofCrtRecoveryWork.finishCost state first.bound last.checkBound+1
      match SchoofCrtRecoveryWork.finish state first.bound last.checkBound with
      | none => ⟨none,paid,processed.retained,first.rootCalls+last.rootCalls,processed.emitted,selected.searches,selected.chosen⟩
      | some trace => ⟨some (order p trace),paid+orderCost p trace,processed.retained,
          first.rootCalls+last.rootCalls,processed.emitted,selected.searches,selected.chosen⟩

noncomputable def budget (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) : Nat :=
  SchoofCounterRootPolicyWork.beginBudget (policy config) height+
    SchoofCounterSelectionWork.budget p (SchoofCounterRootPolicyWork.begin (policy config) p).bound config.oddOnly inputs 1 0+
    SchoofCounterInterleavedWork.budget config.curve (steps config inputs prime) 1+
    SchoofCounterRootPolicyWork.finishBudget (policy config) height+
    SchoofCrtRecoveryWork.finishBudget
      (1+((steps config inputs prime).map (fun step => (ell step).size)).sum) (height+3) (height+3)+
    orderBudget height+21

theorem complete_cost (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (count config inputs prime).work+(count config inputs prime).retained≤budget config inputs prime := by
  have h := height_large config
  have field := field_bits config
  have first := SchoofCounterRootPolicyWork.begin_cost (policy config) p height h field
  have last := SchoofCounterRootPolicyWork.finish_cost (policy config) p height h field
  have beginBits := SchoofCounterRootPolicyWork.begin_bits (policy config) p height field
  have endBits := SchoofCounterRootPolicyWork.finish_bits (policy config) p height field
  have controls := selection_cost config inputs
  have processed := SchoofCounterInterleavedWork.complete_cost config.curve (steps config inputs prime) 0 1 1 (by decide) (by decide)
  unfold count
  dsimp only
  cases returned : (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).result with
  | none =>
      change (SchoofCounterRootPolicyWork.begin (policy config) p).work+(selection config inputs).work+
        (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).work+20+1+
        (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).retained≤_
      unfold budget
      omega
  | some state =>
      have stateBound := SchoofCounterInterleavedWork.output_bounds config.curve (steps config inputs prime) 0 1 1
        (by decide) (by decide) state returned
      have finishing := SchoofCrtRecoveryWork.finish_cost_bound state
        (SchoofCounterRootPolicyWork.begin (policy config) p).bound
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound
        (1+((steps config inputs prime).map (fun step => (ell step).size)).sum) (height+3) (height+3)
        stateBound.1 stateBound.2.2 beginBits endBits
      cases accepted : SchoofCrtRecoveryWork.finish state (SchoofCounterRootPolicyWork.begin (policy config) p).bound
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound with
      | none =>
          dsimp only
          rw [accepted]
          dsimp only
          unfold budget
          omega
      | some trace =>
          have absolute := finish_accepted state _ _ trace accepted
          have tb := (Nat.size_le_size absolute).trans endBits
          have final := order_cost p height trace field tb
          dsimp only
          rw [accepted]
          dsimp only
          unfold budget
          omega

theorem value_erasure (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (count config inputs prime).result=
      (SchoofCounterInterleavedWork.recover config.curve (steps config inputs prime)
        (SchoofCounterRootPolicyWork.begin (policy config) p).bound
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound).result.map (order p) := by
  unfold count SchoofCounterInterleavedWork.recover
  dsimp only
  cases (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).result with
  | none => rfl
  | some state =>
      dsimp only
      cases SchoofCrtRecoveryWork.finish state (SchoofCounterRootPolicyWork.begin (policy config) p).bound
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound <;> rfl

theorem actual_interval :
    -((SchoofCounterRootPolicyWork.begin (policy config) p).bound : Int)≤actualTrace p config.curve.a config.curve.b ∧
      actualTrace p config.curve.a config.curve.b≤(SchoofCounterRootPolicyWork.begin (policy config) p).bound ∧
      (actualTrace p config.curve.a config.curve.b).natAbs≤
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound := by
  rw [SchoofCounterRootPolicyWork.begin_bound,SchoofCounterRootPolicyWork.finish_bound]
  cases e : config.elementary with
  | false =>
      have hasse := actual_trace_hasse p config.curve.a config.curve.b
      have interval := SchoofTraceReduction.hasse_stopping_interval p (actualTrace p config.curve.a config.curve.b) hasse
      have accepted := SchoofTraceReduction.hasse_integer_sqrt_bound p (actualTrace p config.curve.a config.curve.b) hasse
      simpa only [policy,e,Bool.false_eq_true,↓reduceIte,Nat.cast_add,Nat.cast_mul,Nat.cast_ofNat] using And.intro interval.1 (And.intro interval.2 accepted)
  | true =>
      have odd : ringChar (ZMod p)≠2 := by rw [ZMod.ringChar_zmod_n]; have := config.curve.large; omega
      have elementary := SchoofElementaryBound.shortCurve_elementary_trace_bounds
        (config.curve.a : ZMod p) (config.curve.b : ZMod p) odd
      have bounds : -(p : Int)≤actualTrace p config.curve.a config.curve.b ∧
          actualTrace p config.curve.a config.curve.b≤p := by
        simpa only [ZMod.card,actualTrace] using elementary
      have accepted : (actualTrace p config.curve.a config.curve.b).natAbs≤p := by
        obtain ⟨lower,upper⟩ := bounds
        cases value : actualTrace p config.curve.a config.curve.b <;> simp only [value] at lower upper ⊢ <;> omega
      simpa only [policy,e,↓reduceIte] using And.intro bounds.1 (And.intro bounds.2 accepted)

theorem actual_order (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) (distinct : inputs.Nodup)
    (wide : 2*(SchoofCounterRootPolicyWork.begin (policy config) p).bound<(inputs.filter (fun q => q≠p)).prod) :
    (count config inputs prime).result=some (Nat.card
      (QuadraticTwistCount.shortCurve (config.curve.a : ZMod p) (config.curve.b : ZMod p)).Point : Int) := by
  have interval := actual_interval config
  have recovered := SchoofCounterInterleavedWork.recovers_actual config.curve (steps config inputs prime) _ _
    (selected_coprime config inputs prime distinct) (selected_wide config inputs prime wide) interval.1 interval.2.1 interval.2.2
  rw [value_erasure,recovered,Option.map_some]
  unfold order actualTrace
  congr 1
  omega

theorem emitted_erasure (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (count config inputs prime).emitted=(SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).emitted := by
  unfold count
  dsimp only
  cases (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).result with
  | none => rfl
  | some state =>
      dsimp only
      cases SchoofCrtRecoveryWork.finish state (SchoofCounterRootPolicyWork.begin (policy config) p).bound
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound <;> rfl

def callbackEvents (enabled : Bool) (report : Report) : List SchoofSourceCRT.Residue :=
  if enabled then report.emitted else []

theorem source_observations (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) :
    (count config inputs prime).chosen=(selection config inputs).chosen ∧
      (count config inputs prime).searches=(selection config inputs).searches := by
  unfold count
  dsimp only
  cases (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).result with
  | none => exact ⟨rfl,rfl⟩
  | some state =>
      dsimp only
      cases SchoofCrtRecoveryWork.finish state (SchoofCounterRootPolicyWork.begin (policy config) p).bound
        (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound <;> exact ⟨rfl,rfl⟩

theorem root_calls_completed (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) (state : Nat×Nat)
    (returned : (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).result=some state) :
    (count config inputs prime).rootCalls=if config.curve.csharp then (if config.elementary then 0 else 2) else 1 := by
  unfold count
  dsimp only
  rw [returned]
  dsimp only
  cases SchoofCrtRecoveryWork.finish state (SchoofCounterRootPolicyWork.begin (policy config) p).bound
    (SchoofCounterRootPolicyWork.finish (policy config) p (SchoofCounterRootPolicyWork.begin (policy config) p).storedRoot).checkBound <;>
    exact SchoofCounterRootPolicyWork.total_calls (policy config) p

theorem callback_count_completed (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q)
    (enabled : Bool) (state : Nat×Nat)
    (returned : (SchoofCounterInterleavedWork.run config.curve (steps config inputs prime) 0 1).result=some state) :
    (callbackEvents enabled (count config inputs prime)).length=
      if enabled then (selection config inputs).chosen.length else 0 := by
  have emitted := SchoofCounterInterleavedWork.emitted_complete config.curve (steps config inputs prime) 0 1 state returned
  rw [callbackEvents]
  split
  · rw [emitted_erasure,emitted]
    simpa only [SchoofCounterInterleavedWork.values,List.length_map] using selected_length config inputs prime
  · rfl

def externalWork (preselected enabled : Bool) (prefixPreparationWork : Nat) (nextPrimeWork : Nat→Nat)
    (callbackWork : SchoofSourceCRT.Residue→Nat) (report : Report) : Nat :=
  (if preselected then prefixPreparationWork else 0)+(report.searches.map nextPrimeWork).sum+
    ((callbackEvents enabled report).map callbackWork).sum

theorem cost_with_external (inputs : List Nat) (prime : ∀ q∈inputs, Nat.Prime q) (enabled : Bool)
    (prefixPreparationWork : Nat) (nextPrimeWork : Nat→Nat) (callbackWork : SchoofSourceCRT.Residue→Nat) :
    let report := count config inputs prime
    report.work+report.retained+externalWork config.oddOnly enabled prefixPreparationWork nextPrimeWork callbackWork report≤
      budget config inputs prime+externalWork config.oddOnly enabled prefixPreparationWork nextPrimeWork callbackWork report :=
  Nat.add_le_add_right (complete_cost config inputs prime) _

end Cryptopals.SchoofCounterBoundaryWork
