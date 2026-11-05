import SEAAtkinDivisorInvariant

set_option autoImplicit false
set_option Elab.async false

/-! The actual shrinking outer loop and once-only output copy. The
remaining-value/divisor measure proves termination with no artificial
fuel cutoff. Both original guards are kept in their source forms. -/
namespace Cryptopals.SEAAtkinDivisorPrograms

open SEAAtkinDivisorPrices

structure Report where
  factors : List Nat
  residue : Nat
  rounds : Nat
  divisions : Nat
  work : Nat

theorem step_decrease (csharp : Bool) (value divisor next : Nat) (lower : 2≤divisor)
    (active : running csharp value divisor) (smaller : next≤value) :
    next+2-(divisor+1)<value+2-divisor := by
  have domain := running_domain csharp value divisor lower active
  omega

def loop (csharp : Bool) (value divisor : Nat) (lower : 2≤divisor) : Report :=
  if active : running csharp value divisor then
    if value%divisor=0 then
      let stripped := SEAAtkinDivisorStrip.compute divisor value lower
        (running_domain csharp value divisor lower active).1
      let later := loop csharp stripped.residue (divisor+1) (by omega)
      ⟨divisor::later.factors,later.residue,later.rounds+1,stripped.divisions+later.divisions,
        guardCost csharp value divisor+checkCost value divisor+appendCost divisor+stripped.work+
          incrementCost divisor+later.work+6⟩
    else
      let later := loop csharp value (divisor+1) (by omega)
      ⟨later.factors,later.residue,later.rounds+1,later.divisions,
        guardCost csharp value divisor+checkCost value divisor+incrementCost divisor+later.work+4⟩
  else
    ⟨if 1<value then [value] else [],value,0,0,guardCost csharp value divisor+finishCost value+4⟩
termination_by value+2-divisor
decreasing_by
  · exact step_decrease csharp value divisor _ lower active
      (SEAAtkinDivisorStrip.basic divisor value lower (running_domain csharp value divisor lower active).1).1
  · exact step_decrease csharp value divisor value lower active (Nat.le_refl _)

def copyCost (values : List Nat) : Nat := (values.map (fun value => charge value 0+2)).sum+3

def compute (csharp : Bool) (value : Nat) : Report :=
  let before := loop csharp value 2 (Nat.le_refl _)
  {before with work := before.work+copyCost before.factors+charge 2 0+8}

theorem zero_exact (csharp : Bool) : (compute csharp 0).factors=[] := by
  unfold compute
  dsimp only
  rw [loop]
  cases csharp <;> simp [running]

theorem one_exact (csharp : Bool) : (compute csharp 1).factors=[] := by
  unfold compute
  dsimp only
  rw [loop]
  cases csharp <;> simp [running]

end Cryptopals.SEAAtkinDivisorPrograms
