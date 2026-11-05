import SEAAtkinMatrixWork

set_option autoImplicit false
set_option Elab.async false

/-! Both actual short-circuit scalar tests and the literal signed
companion tuple. Python tests b=c before c=0; C# tests b=0 before c=0. -/
namespace Cryptopals.SEAAtkinMatrixGuardWork

open SchoofCrtStepWork SEAFieldScalarWork SEAAtkinMatrixWork

def firstCheck (csharp : Bool) (value : Value) : Prop :=
  if csharp then value.b=0 else value.b=value.c

instance (csharp : Bool) (value : Value) : Decidable (firstCheck csharp value) :=
  by unfold firstCheck; infer_instance

def firstCost (csharp : Bool) (value : Value) : Nat :=
  if csharp then charge value.b 0 else charge value.b value.c

def scalarValue (csharp : Bool) (value : Value) : Bool :=
  if firstCheck csharp value then
    if value.c=0 then
      if value.a=value.d then decide (value.a≠0) else false
    else false
  else false

def scalarCost (csharp : Bool) (value : Value) : Nat :=
  firstCost csharp value+3+
    if firstCheck csharp value then
      charge value.c 0+3+
        if value.c=0 then
          charge value.a value.d+3+
            if value.a=value.d then charge value.a 0+3 else 0
        else 0
    else 0

def scalarBudget (bits : Nat) : Nat := 4*(2*bits+1)^2+12

theorem scalar_iff (csharp : Bool) (value : Value) :
    scalarValue csharp value=true ↔ value.b=0 ∧ value.c=0 ∧ value.a=value.d ∧ value.a≠0 := by
  cases csharp <;> simp [scalarValue,firstCheck]
  omega

theorem scalar_host_agreement (value : Value) : scalarValue false value=scalarValue true value := by
  have left := scalar_iff false value
  have right := scalar_iff true value
  cases hl : scalarValue false value <;> cases hr : scalarValue true value <;> simp_all

theorem first_cost (csharp : Bool) (bits : Nat) (value : Value) (bounded : Bounded bits value) :
    firstCost csharp value≤(2*bits+1)^2 := by
  cases csharp
  · exact charge_bound value.b value.c bits bounded.2.1 bounded.2.2.1
  · exact charge_bound value.b 0 bits bounded.2.1 (by simp)

theorem scalar_complete_cost (csharp : Bool) (bits : Nat) (value : Value) (bounded : Bounded bits value) :
    scalarCost csharp value≤scalarBudget bits := by
  have first := first_cost csharp bits value bounded
  have second := charge_bound value.c 0 bits bounded.2.2.1 (by simp)
  have third := charge_bound value.a value.d bits bounded.1 bounded.2.2.2
  have fourth := charge_bound value.a 0 bits bounded.1 (by simp)
  unfold scalarCost scalarBudget
  split_ifs <;> omega

def companion (csharp : Bool) (p : Nat) (trace determinant : Int) : Value :=
  ⟨0,normalize csharp p (-determinant),1,trace⟩

def companionCost (csharp : Bool) (p : Nat) (trace determinant : Int) : Nat :=
  charge determinant 0+normalizeCost csharp p (-determinant)+
    charge 0 0+charge (normalize csharp p (-determinant)) 0+charge 1 0+charge trace 0+8

def companionHeight (p determinantBits traceBits : Nat) : Nat :=
  max determinantBits (max traceBits (max p.size 1))

def companionBudget (p determinantBits traceBits : Nat) : Nat :=
  5*(2*companionHeight p determinantBits traceBits+1)^2+normalizeBudget p determinantBits+8

theorem companion_canonical (csharp : Bool) (p : Nat) (large : 1<p) (trace determinant : Int)
    (traceRange : 0≤trace ∧ trace<p) : Canonical p (companion csharp p trace determinant) := by
  have entry := normalize_canonical csharp p (by omega) (-determinant)
  change (0≤(0 : Int) ∧ (0 : Int)<p) ∧ _ ∧ (0≤(1 : Int) ∧ (1 : Int)<p) ∧ _
  exact ⟨⟨by omega,by omega⟩,entry,⟨by omega,by omega⟩,traceRange⟩

theorem companion_bounded (csharp : Bool) (p determinantBits traceBits : Nat) (positive : 0<p)
    (trace determinant : Int) (traceBound : trace.natAbs.size≤traceBits) :
    Bounded (companionHeight p determinantBits traceBits) (companion csharp p trace determinant) := by
  have entry := normalize_bits csharp p positive (-determinant)
  dsimp only [Bounded,companion]
  simp only [Int.natAbs_zero,Int.natAbs_one,Nat.size_zero,Nat.size_one]
  unfold companionHeight
  omega

theorem companion_complete_cost (csharp : Bool) (p determinantBits traceBits : Nat) (positive : 0<p)
    (trace determinant : Int) (traceBound : trace.natAbs.size≤traceBits) (determinantBound : determinant.natAbs.size≤determinantBits) :
    companionCost csharp p trace determinant≤companionBudget p determinantBits traceBits := by
  let h := companionHeight p determinantBits traceBits
  have hb : determinant.natAbs.size≤h := by dsimp only [h,companionHeight]; omega
  have ht : trace.natAbs.size≤h := by dsimp only [h,companionHeight]; omega
  have he : (normalize csharp p (-determinant)).natAbs.size≤h :=
    (normalize_bits csharp p positive _).trans (by dsimp only [h,companionHeight]; omega)
  have hz : (0 : Int).natAbs.size≤h := by simp
  have ho : (1 : Int).natAbs.size≤h := by dsimp only [h,companionHeight]; simp only [Int.natAbs_one,Nat.size_one]; omega
  have neg := charge_bound determinant 0 h hb hz
  have zero := charge_bound 0 0 h hz hz
  have reduced := charge_bound (normalize csharp p (-determinant)) 0 h he hz
  have one := charge_bound 1 0 h ho hz
  have copied := charge_bound trace 0 h ht hz
  have norm := normalize_complete_cost csharp p determinantBits positive (-determinant) (by simpa only [Int.natAbs_neg] using determinantBound)
  unfold companionCost companionBudget
  change _≤5*(2*h+1)^2+_+8
  omega

theorem companion_host_agreement (p : Nat) (positive : 0<p) (trace determinant : Int) :
    companion false p trace determinant=companion true p trace determinant := by
  unfold companion
  rw [normalization_host_agreement p positive]

end Cryptopals.SEAAtkinMatrixGuardWork
