import SEAEtaNewtonLoop

set_option autoImplicit false

/-! Integer and composite-modulus host agreement for complete Newton loops.
The two normalization/division conventions have identical returned values,
first failure, prefix data and counters. Their arithmetic costs remain
separate. No successful-run or norm-recurrence assumption is required. -/
namespace Cryptopals.SEAEtaNewtonHostAgreement

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonGeneration SEAEtaNewtonStageBounds

theorem one_values (left right : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i j : Nat) (same : left.modulus=right.modulus) :
    (one left route config sums previous i j).values=(one right route config sums previous i j).values := by
  have normals : normalize left=normalize right := funext (fun value => host_agreement left right value same)
  simp only [one,SEASeriesMultiplyWork.values_erasure,normals]

theorem prepared_products (left right : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (same : left.modulus=right.modulus) :
    (prepare left route config sums previous i count start).products=(prepare right route config sums previous i count start).products := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih =>
      have first := one_values left right route config sums previous i start same
      have later := ih (start+1)
      simp only [prepare,first,later]

theorem generated_state (left right : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat) (incoming : Nat→Int) (same : left.modulus=right.modulus) :
    (source left route config sums previous i count start incoming).state=
      (source right route config sums previous i count start incoming).state := by
  rw [source_state_coupling left route config sums previous i count start incoming,
    source_state_coupling right route config sums previous i count start incoming,
    prepared_products left right route config sums previous i count start same]

theorem stage_values (left right : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i : Nat) (same : left.modulus=right.modulus) :
    (SEAEtaNewtonStage.compute left route config sums previous i).values=(SEAEtaNewtonStage.compute right route config sums previous i).values ∧
      (SEAEtaNewtonStage.compute left route config sums previous i).failure=(SEAEtaNewtonStage.compute right route config sums previous i).failure ∧
      (SEAEtaNewtonStage.compute left route config sums previous i).checked=(SEAEtaNewtonStage.compute right route config sums previous i).checked := by
  let totalsLeft := flat (source left route config sums previous i i 1 (fun _ => 0)).state (target route config i)
  let totalsRight := flat (source right route config sums previous i i 1 (fun _ => 0)).state (target route config i)
  have totals : totalsLeft=totalsRight := congrArg (fun state => flat state (target route config i))
    (generated_state left right route config sums previous i i 1 (fun _ => 0) same)
  have divided := SEAEtaNewtonDivision.host_agreement left right totalsLeft totalsLeft.length i 0 same
  change (SEAEtaNewtonDivision.run left totalsLeft.length i totalsLeft 0).values=(SEAEtaNewtonDivision.run right totalsRight.length i totalsRight 0).values ∧
    (SEAEtaNewtonDivision.run left totalsLeft.length i totalsLeft 0).failure=(SEAEtaNewtonDivision.run right totalsRight.length i totalsRight 0).failure ∧
    (SEAEtaNewtonDivision.run left totalsLeft.length i totalsLeft 0).checked=(SEAEtaNewtonDivision.run right totalsRight.length i totalsRight 0).checked
  rw [← totals]
  exact divided

def Equivalent (left right : SEAEtaNewtonLoop.Report) : Prop :=
  left.history=right.history ∧ left.completed=right.completed ∧ left.partialValues=right.partialValues ∧ left.failure=right.failure ∧
    left.checked=right.checked ∧ left.products=right.products ∧ left.writes=right.writes ∧ left.attempted=right.attempted

theorem complete_run (left right : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (count i : Nat) (same : left.modulus=right.modulus) :
    Equivalent (SEAEtaNewtonLoop.run left route config sums count i previous)
      (SEAEtaNewtonLoop.run right route config sums count i previous) := by
  induction count generalizing i previous with
  | zero => exact ⟨rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl⟩
  | succ count ih =>
      obtain ⟨values,failures,checks⟩ := stage_values left right route config sums previous i same
      cases first : (SEAEtaNewtonStage.compute left route config sums previous i).failure with
      | some k =>
          have other := failures.symm.trans first
          simp only [Equivalent,SEAEtaNewtonLoop.run,first,other,values,checks,
            SEAEtaNewtonStage.product_calls,SEAEtaNewtonStage.writes_exact,and_self]
      | none =>
          have other := failures.symm.trans first
          obtain ⟨history,completed,partialRow,failure,checked,products,writes,attempted⟩ := ih (i := i+1)
            (previous := SEAEtaNewtonLoop.store previous i (SEAEtaNewtonStage.compute right route config sums previous i).values)
          simp only [Equivalent,SEAEtaNewtonLoop.run,first,other,values,checks,history,completed,partialRow,failure,
            checked,products,writes,attempted,SEAEtaNewtonStage.product_calls,SEAEtaNewtonStage.writes_exact,and_self]

theorem complete (left right : Context) (route : Route) (config : Config) (sums : Nat→List Int)
    (same : left.modulus=right.modulus) :
    Equivalent (SEAEtaNewtonLoop.compute left route config sums) (SEAEtaNewtonLoop.compute right route config sums) :=
  complete_run left right route config sums (SEAEtaNewtonLoop.initialHistory route config) config.stages 1 same

end Cryptopals.SEAEtaNewtonHostAgreement
