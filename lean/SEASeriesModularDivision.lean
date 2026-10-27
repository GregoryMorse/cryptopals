import SEASeriesEuclidStart

set_option autoImplicit false

/-! Actual modular denominator division, including composite coefficient
moduli. A nonunit is rejected even when its numerator is zero. C# uses the
unreduced terminal coefficient; Python reduces it before multiplication. -/
namespace Cryptopals.SEASeriesModularDivision

open EuclidCoefficientInvariant EuclidInverseTrace SEASeriesEuclidStart
open SEASeriesReductionWork

def start (csharp : Bool) (divisor modulus : Nat) : State :=
  if csharp then rawInitial divisor modulus else initial divisor modulus

def final (csharp : Bool) (divisor modulus : Nat) : State := terminal (start csharp divisor modulus)

def coefficient (csharp : Bool) (divisor modulus : Nat) : Int :=
  if csharp then (final csharp divisor modulus).oldS else (final csharp divisor modulus).oldS % modulus

def compute (context : Context) (value : Int) (divisor modulus : Nat) : Option Int :=
  if (final context.csharp divisor modulus).oldR = 1 then
    some (normalize context (value * coefficient context.csharp divisor modulus))
  else none

theorem final_same (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    final csharp divisor modulus = terminal (rawInitial divisor modulus) := by
  cases csharp
  · exact (terminal_same divisor modulus positive).symm
  · rfl

theorem unit_iff (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    (final csharp divisor modulus).oldR = 1 ↔ divisor.Coprime modulus := by
  rw [final_same csharp divisor modulus positive,terminal_gcd]

theorem final_remainder_bound (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    (final csharp divisor modulus).oldR ≤ modulus := by
  rw [final_same csharp divisor modulus positive,terminal_same divisor modulus positive]
  exact (terminal_valid modulus _ (initial_valid divisor modulus positive)).oldRBound

theorem final_coefficient_bits (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    (final csharp divisor modulus).oldS.natAbs.size ≤ modulus.size := by
  rw [final_same csharp divisor modulus positive]
  exact terminal_coefficient_bits divisor modulus modulus.size positive (le_refl _)

theorem coefficient_bits (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    (coefficient csharp divisor modulus).natAbs.size ≤ modulus.size := by
  cases csharp
  · exact SchoofCrtStepWork.canonical_bits _ modulus modulus.size
      ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ (by omega)⟩ (le_refl _)
  · exact terminal_coefficient_bits divisor modulus modulus.size positive (le_refl _)

theorem coefficient_mod (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    coefficient csharp divisor modulus % (modulus : Int) =
      (terminal (rawInitial divisor modulus)).oldS % (modulus : Int) := by
  simp only [coefficient,final_same csharp divisor modulus positive]
  cases csharp <;> simp

theorem coefficient_cast (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus) :
    (coefficient csharp divisor modulus : ZMod modulus) =
      ((terminal (rawInitial divisor modulus)).oldS : ZMod modulus) := by
  simp only [coefficient,final_same csharp divisor modulus positive]
  cases csharp <;> simp only [Bool.false_eq_true,ite_false,ite_true,ZMod.intCast_mod]

theorem coefficient_inverse (csharp : Bool) (divisor modulus : Nat) (positive : 0 < modulus)
    (unit : divisor.Coprime modulus) :
    (coefficient csharp divisor modulus : ZMod modulus) * (divisor : ZMod modulus) = 1 := by
  rw [coefficient_cast csharp divisor modulus positive]
  have law := terminal_coefficient_law divisor modulus
  rw [terminal_gcd,show Nat.gcd divisor modulus=1 from unit,Nat.cast_one] at law
  exact law

theorem product_mod (csharp : Bool) (value : Int) (divisor modulus : Nat) (positive : 0 < modulus) :
    (value * coefficient csharp divisor modulus) % (modulus : Int) =
      (value * (terminal (rawInitial divisor modulus)).oldS) % (modulus : Int) := by
  rw [Int.mul_emod,coefficient_mod csharp divisor modulus positive,← Int.mul_emod]

theorem returned_iff (context : Context) (value : Int) (divisor modulus : Nat) (answer : Int)
    (modular : context.modulus = some modulus) :
    compute context value divisor modulus = some answer ↔ divisor.Coprime modulus ∧
      answer = (value * (terminal (rawInitial divisor modulus)).oldS) % (modulus : Int) := by
  have positive : 0 < modulus := by have := context.valid modulus modular; omega
  by_cases unit : divisor.Coprime modulus
  · simp only [compute,(unit_iff context.csharp divisor modulus positive).mpr unit,ite_true,
      modular_exact context _ modulus modular,product_mod context.csharp value divisor modulus positive,
      Option.some.injEq]
    constructor
    · intro same; exact ⟨unit,same.symm⟩
    · rintro ⟨_,same⟩; exact same.symm
  · have reject := mt (unit_iff context.csharp divisor modulus positive).mp unit
    simp only [compute,reject,ite_false,reduceCtorEq,unit,false_and]

theorem rejected_iff (context : Context) (value : Int) (divisor modulus : Nat)
    (modular : context.modulus = some modulus) :
    compute context value divisor modulus = none ↔ ¬divisor.Coprime modulus := by
  have positive : 0 < modulus := by have := context.valid modulus modular; omega
  by_cases unit : divisor.Coprime modulus
  · simp only [compute,(unit_iff context.csharp divisor modulus positive).mpr unit,ite_true,reduceCtorEq]
    constructor
    · exact False.elim
    · intro impossible; exact impossible unit
  · simp only [compute,mt (unit_iff context.csharp divisor modulus positive).mp unit,ite_false,
      unit,not_false_eq_true]

theorem returned_canonical (context : Context) (value : Int) (divisor modulus : Nat) (answer : Int)
    (modular : context.modulus = some modulus) (returned : compute context value divisor modulus = some answer) :
    0 ≤ answer ∧ answer < (modulus : Int) := by
  obtain ⟨unit,rfl⟩ := (returned_iff context value divisor modulus answer modular).mp returned
  have positive : 0 < modulus := by have := context.valid modulus modular; omega
  exact ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ (by omega)⟩

theorem returned_product (context : Context) (value : Int) (divisor modulus : Nat) (answer : Int)
    (modular : context.modulus = some modulus) (returned : compute context value divisor modulus = some answer) :
    (answer : ZMod modulus) * (divisor : ZMod modulus) = (value : ZMod modulus) := by
  have positive : 0 < modulus := by have := context.valid modulus modular; omega
  have unit := ((returned_iff context value divisor modulus answer modular).mp returned).1
  have accepted := (unit_iff context.csharp divisor modulus positive).mpr unit
  have same : answer=normalize context (value*coefficient context.csharp divisor modulus) := by
    simpa only [compute,accepted,ite_true,Option.some.injEq] using returned.symm
  rw [same,modular_exact context _ modulus modular,ZMod.intCast_mod,Int.cast_mul,mul_assoc,
    coefficient_inverse context.csharp divisor modulus positive unit,mul_one]

theorem host_agreement (left right : Context) (value : Int) (divisor modulus : Nat)
    (hl : left.modulus=some modulus) (hr : right.modulus=some modulus) :
    compute left value divisor modulus = compute right value divisor modulus := by
  by_cases unit : divisor.Coprime modulus
  · have a := (returned_iff left value divisor modulus _ hl).mpr ⟨unit,rfl⟩
    have b := (returned_iff right value divisor modulus _ hr).mpr ⟨unit,rfl⟩
    exact a.trans b.symm
  · rw [(rejected_iff left value divisor modulus hl).mpr unit,
      (rejected_iff right value divisor modulus hr).mpr unit]

theorem zero_accepted_iff (context : Context) (divisor modulus : Nat)
    (modular : context.modulus=some modulus) :
    compute context 0 divisor modulus=some 0 ↔ divisor.Coprime modulus := by
  rw [returned_iff context 0 divisor modulus 0 modular]
  simp only [zero_mul,Int.zero_emod,and_true]

theorem output_bits (context : Context) (value : Int) (divisor modulus : Nat) (answer : Int)
    (modular : context.modulus=some modulus) (returned : compute context value divisor modulus=some answer) :
    answer.natAbs.size ≤ modulus.size :=
  SchoofCrtStepWork.canonical_bits answer modulus modulus.size
    (returned_canonical context value divisor modulus answer modular returned) (le_refl _)

end Cryptopals.SEASeriesModularDivision
