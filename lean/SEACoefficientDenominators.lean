import SEAUnreducedQuotientWork
import SEACoefficientIndices

set_option autoImplicit false

/-! Exact characteristic boundary of both coefficient routes. Every
denominator is tested, even when the corresponding numerator vanishes.
The boundary concerns the complete requested precision, not a favorable
coefficient trace or a successful prefix supplied by the caller. -/
namespace Cryptopals.SEACoefficientDenominators

def OdeUnits (p terms : Nat) : Prop :=
  ∀ n, 2 ≤ n → n ≤ terms+1 → ((2*n+1 : Nat) : ZMod p) ≠ 0

def DirectUnits (p terms : Nat) : Prop :=
  (1 ≤ terms → (5 : ZMod p) ≠ 0) ∧
  (2 ≤ terms → (7 : ZMod p) ≠ 0) ∧
  ∀ k, 3 ≤ k → k ≤ terms → (((k-2)*(2*k+3) : Nat) : ZMod p) ≠ 0

theorem small_nat_is_unit (p n : Nat) (positive : 0<n) (small : n<p) : (n : ZMod p) ≠ 0 := by
  intro zero
  have divides := (ZMod.natCast_eq_zero_iff n p).mp zero
  have lower := Nat.le_of_dvd positive divides
  omega

theorem ode_units_of_characteristic (p terms : Nat) (large : 2*terms+3<p) : OdeUnits p terms := by
  intro n positive within
  exact small_nat_is_unit p (2*n+1) (by omega) (by omega)

theorem ode_units_force_characteristic (p terms : Nat) (prime : Nat.Prime p) (large : 3<p)
    (units : OdeUnits p terms) : 2*terms+3<p := by
  by_contra notLarge
  have odd := prime.eq_two_or_odd.resolve_left (by omega)
  let n := (p-1)/2
  have split : 2*n+1=p := by dsimp only [n]; omega
  have positive : 2 ≤ n := by omega
  have within : n ≤ terms+1 := by omega
  have nonzero := units n positive within
  rw [split] at nonzero
  exact nonzero (by simp)

theorem ode_units_iff (p terms : Nat) (prime : Nat.Prime p) (large : 3<p) :
    OdeUnits p terms ↔ 2*terms+3<p :=
  ⟨ode_units_force_characteristic p terms prime large, ode_units_of_characteristic p terms⟩

theorem direct_units_of_characteristic (p terms : Nat) [Fact (Nat.Prime p)]
    (large : 2*terms+3<p) : DirectUnits p terms := by
  refine ⟨fun positive => small_nat_is_unit p 5 (by omega) (by omega),
    fun positive => small_nat_is_unit p 7 (by omega) (by omega), ?_⟩
  intro k positive within
  rw [Nat.cast_mul]
  exact mul_ne_zero (small_nat_is_unit p (k-2) (by omega) (by omega))
    (small_nat_is_unit p (2*k+3) (by omega) (by omega))

theorem direct_units_force_characteristic (p terms : Nat) (prime : Nat.Prime p) (large : 3<p)
    (units : DirectUnits p terms) : 2*terms+3<p := by
  by_contra notLarge
  have odd := prime.eq_two_or_odd.resolve_left (by omega)
  by_cases five : p=5
  · have nonzero := units.1 (by omega : 1 ≤ terms)
    apply nonzero
    change ((5 : Nat) : ZMod p)=0
    rw [ZMod.natCast_eq_zero_iff, five]
  by_cases seven : p=7
  · have nonzero := units.2.1 (by omega : 2 ≤ terms)
    apply nonzero
    change ((7 : Nat) : ZMod p)=0
    rw [ZMod.natCast_eq_zero_iff, seven]
  let k := (p-3)/2
  have split : 2*k+3=p := by dsimp only [k]; omega
  have positive : 3 ≤ k := by omega
  have within : k ≤ terms := by omega
  have nonzero := units.2.2 k positive within
  rw [Nat.cast_mul, split] at nonzero
  exact nonzero (by simp)

theorem direct_units_iff (p terms : Nat) [Fact (Nat.Prime p)] (large : 3<p) :
    DirectUnits p terms ↔ 2*terms+3<p :=
  ⟨direct_units_force_characteristic p terms Fact.out large,
    direct_units_of_characteristic p terms⟩

theorem routes_same_boundary (p terms : Nat) [Fact (Nat.Prime p)] (large : 3<p) :
    DirectUnits p terms ↔ OdeUnits p terms := by
  rw [direct_units_iff p terms large, ode_units_iff p terms Fact.out large]

theorem first_ode_obstruction (p terms : Nat) [Fact (Nat.Prime p)] (large : 3<p)
    (reached : p ≤ 2*terms+3) :
    ∃ n, 2 ≤ n ∧ n ≤ terms+1 ∧ 2*n+1=p ∧
      ∀ numerator : Int,
        (SEAUnreducedQuotientWork.compute false p numerator (2*n+1)).value=none ∧
        (SEAUnreducedQuotientWork.compute true p numerator (2*n+1)).value=none := by
  have odd := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  let n := (p-1)/2
  have split : 2*n+1=p := by dsimp only [n]; omega
  refine ⟨n,by omega,by omega,split,?_⟩
  intro numerator
  have zero : ((2*(n : Int)+1 : Int) : ZMod p)=0 := by
    have same : 2*(n : Int)+1=(p : Int) := by exact_mod_cast split
    rw [same]
    simp
  exact ⟨SEAUnreducedQuotientWork.zero_denominator_rejects false p numerator _ zero,
    SEAUnreducedQuotientWork.zero_denominator_rejects true p numerator _ zero⟩

theorem auxiliary_precision_boundary (p ell : Nat) [Fact (Nat.Prime p)] (large : 3<p)
    (level : 3 ≤ ell) (odd : ell%2=1) :
    OdeUnits p (SEACoefficientIndices.terms ell) ↔ ell<p := by
  rw [ode_units_iff p _ Fact.out large]
  have split := SEACoefficientIndices.degree_split ell odd
  have length := SEACoefficientIndices.terms_length ell level
  have same : 2*SEACoefficientIndices.terms ell+3=ell := by omega
  rw [same]

end Cryptopals.SEACoefficientDenominators
