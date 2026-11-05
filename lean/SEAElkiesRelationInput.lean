import SEAEtaGeneratorWork

set_option autoImplicit false
set_option Elab.async false

/-! Original parent inputs for the complete eta generator. Both coefficient
routes retain the generator's own fresh validation and denominator scan.
Distinct odd prime characteristics give the stronger ell+1<p bound that
the actual Newton divisions need; it is not an extra success hypothesis. -/
namespace Cryptopals.SEAElkiesRelationInput

open SEAEtaEntryChecks SEAEtaEntryData SEAEtaNewtonLayout SEASeriesReductionWork

theorem prime_gap (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) : ell+1 < p := by
  have pOdd := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  have ellOdd := (Fact.out : Nat.Prime ell).eq_two_or_odd.resolve_left (by omega)
  omega

theorem newton_coprime (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (index : Nat)
    (positive : 0 < index) (inside : index ≤ ell+1) : index.Coprime p := by
  have gap := prime_gap p ell three strict
  apply Nat.Coprime.symm
  apply (Fact.out : Nat.Prime p).coprime_iff_not_dvd.mpr
  intro divides
  have lower := Nat.le_of_dvd positive divides
  omega

def input (p ell : Nat) (integerRelation : Bool) (verification : Nat) (route : Route) : Input :=
  ⟨ell,if integerRelation then none else some p,verification,some route⟩

def context (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool) : Context :=
  ⟨csharp,if integerRelation then none else some p,by
    intro q same
    cases integerRelation
    · have equal : p=q := Option.some.inj same
      subst q
      exact (Fact.out : Nat.Prime p).two_le
    · cases same⟩

def ready (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (integerRelation : Bool)
    (verification : Nat) (route : Route) : Ready :=
  ⟨context csharp p integerRelation,ell,verification,route⟩

theorem input_valid (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (integerRelation : Bool) (verification : Nat) (route : Route) :
    Valid (input p ell integerRelation verification route) := by
  refine ⟨⟨?_,?_⟩,?_,rfl,?_⟩
  · change (3 : Int) ≤ ell
    exact_mod_cast three
  · simpa only [input,Int.toNat_natCast] using (Fact.out : Nat.Prime ell)
  · change (0 : Int) ≤ verification
    omega
  · intro q same
    cases integerRelation
    · have equal : (p : Int)=q := Option.some.inj same
      subst q
      exact_mod_cast (Fact.out : Nat.Prime p).two_le
    · cases same

theorem ready_fields (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)]
    (integerRelation : Bool) (verification : Nat) (route : Route) :
    (ready csharp p ell integerRelation verification route).context.csharp=csharp ∧
      (ready csharp p ell integerRelation verification route).context.modulus=
        (if integerRelation then none else some p) ∧
      (ready csharp p ell integerRelation verification route).ell=ell ∧
      (ready csharp p ell integerRelation verification route).verification=verification ∧
      (ready csharp p ell integerRelation verification route).route=route := ⟨rfl,rfl,rfl,rfl,rfl⟩

theorem entry_returns (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (integerRelation : Bool) (verification : Nat) (route : Route) :
    (SEAEtaEntryData.compute csharp (input p ell integerRelation verification route)).ready=
      some (ready csharp p ell integerRelation verification route) := by
  have accepted := (SEAEtaEntryChecks.validity_iff csharp (input p ell integerRelation verification route)).mpr
    (input_valid p ell three integerRelation verification route)
  simp only [SEAEtaEntryData.compute,accepted,dite_true]
  cases integerRelation <;> rfl

theorem admissible (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (three : 3 ≤ ell) (strict : ell < p) (integerRelation : Bool) (verification : Nat) (route : Route) :
    SEAEtaNewtonCoreResults.Admissible (ready csharp p ell integerRelation verification route).context ell := by
  intro q mode index positive inside
  cases integerRelation
  · have equal : p=q := Option.some.inj mode
    subst q
    exact newton_coprime p ell three strict index positive inside
  · cases mode

end Cryptopals.SEAElkiesRelationInput
