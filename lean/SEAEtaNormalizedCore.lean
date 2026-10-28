import SEAEtaNormalizedBounds

set_option autoImplicit false

/-! The actual normalized low-first eta relation: every coefficient,
canonical composite-ring arrays, supported widths and monic leading row.
The bounds are separate to keep kernel elaboration near 2 GiB. -/
namespace Cryptopals.SEAEtaNormalizedCore

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonSourceInputs
open SEAEtaNewtonSourceExtraction SEAEtaNewtonPolynomialInputs SEAEtaNewtonCoreResults

open SEAEtaNormalizedBounds

variable {R : Type*} [CommRing R]

def normalized (context : Context) (route : Route) (ell verification : Nat) : List (List Int) :=
  (SEAEtaNormalizeWork.compute (outputs context route ell verification)).rows
def Spec (f : Int→+*R) (ell verification : Nat) [NeZero ell] (values : List (List Int)) : Prop :=
  values.length=ell+2 ∧ ∀ x ≤ ell+1,∀ n,
    f ((values.getD x []).getD n 0)=f ((SEAEtaIntegerPolynomial59.rowPolynomial ell verification (ell+1-x)).coeff n)

theorem normalize_spec (f : Int→+*R) (ell verification : Nat) [NeZero ell] (input : List (List Int))
    (raw : RowsSpec f ell verification input) : Spec f ell verification (SEAEtaNormalizeWork.compute input).rows := by
  refine ⟨(SEAEtaNormalizeWork.row_count input).trans raw.1,?_⟩
  intro x within n
  have inside : x < input.length := by rw [raw.1]; omega
  rw [SEAEtaNormalizeWork.coefficient_preserved input x n inside]
  have back : input.length-1-x=ell+1-x := by rw [raw.1]; omega
  rw [back]
  exact (raw.2 (ell+1-x) (by omega)).2 n

theorem integer_spec (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=none) :
    Spec (RingHom.id Int) ell verification (normalized context route ell verification) :=
  normalize_spec _ ell verification _ (integer_outputs context route ell verification mode)

theorem modular_spec (context : Context) (route : Route) (ell verification p : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) :
    Spec (Int.castRingHom (ZMod p)) ell verification (normalized context route ell verification) :=
  normalize_spec _ ell verification _ (modular_outputs context route ell verification p mode units)

theorem coefficient (context : Context) (route : Route) (ell verification x n : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) (inside : x ≤ ell+1) :
    ((normalized context route ell verification).getD x []).getD n 0=
      ((outputs context route ell verification).getD (ell+1-x) []).getD n 0 := by
  change ((SEAEtaNormalizeWork.compute (outputs context route ell verification)).rows.getD x []).getD n 0=_
  rw [SEAEtaNormalizeWork.coefficient_preserved _ x n (by rw [source_length context route ell verification admissible]; omega)]
  have back : (outputs context route ell verification).length-1-x=ell+1-x := by
    rw [source_length context route ell verification admissible]
    omega
  rw [back]

theorem width_bound (context : Context) (route : Route) (ell verification x : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) (inside : x ≤ ell+1) :
    ((normalized context route ell verification).getD x []).length ≤ pole ell (ell+1-x)+1 := by
  have bound := SEAEtaTrim.reversed_width (outputs context route ell verification) x
    (by rw [source_length context route ell verification admissible]; omega)
  rw [source_length context route ell verification admissible] at bound
  have back : ell+2-1-x=ell+1-x := by omega
  rw [back,source_shape context route ell verification (ell+1-x) admissible (by omega)] at bound
  simpa only [normalized,SEAEtaNormalizeWork.values_exact] using bound

theorem canonical (context : Context) (route : Route) (ell verification p x : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (mode : context.modulus=some p)
    (units : ∀ j,0 < j → j ≤ ell+1 → j.Coprime p) (inside : x ≤ ell+1) :
    SEAEtaNewtonCanonical.Canonical p ((normalized context route ell verification).getD x []) := by
  have admissible : Admissible context ell := by intro q same; have equal : p=q := Option.some.inj (mode.symm.trans same); subst q; exact units
  intro n
  have raw := modular_outputs_canonical context route ell verification p mode units (ell+1-x) (by omega) n
  simpa only [coefficient context route ell verification x n admissible inside] using raw

theorem singleton_of_width (values : List Int) (bound : values.length ≤ 1) (first : values.getD 0 0=1) :
    values=[1] := by
  cases values with
  | nil => simp only [List.getD_nil] at first; norm_num at first
  | cons head tail =>
      have value : head=1 := first
      have empty : tail.length=0 := by simp only [List.length_cons] at bound; omega
      rw [List.length_eq_zero_iff.mp empty,value]

theorem leading_row (context : Context) (route : Route) (ell verification : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (admissible : Admissible context ell) :
    (normalized context route ell verification).getD (ell+1) []=[1] := by
  have width := width_bound context route ell verification (ell+1) admissible (le_refl _)
  have bound : ((normalized context route ell verification).getD (ell+1) []).length ≤ 1 := by
    simpa only [Nat.sub_self,pole,Nat.zero_mul,Nat.zero_div,Nat.zero_add] using width
  apply singleton_of_width _ bound
  have base := (SEAEtaIntegerPolynomial59.polynomial_first_prefix_complete ell verification).1
  cases mode : context.modulus with
  | none =>
      have result := (integer_spec context route ell verification mode).2 (ell+1) (le_refl _) 0
      simpa [base] using result
  | some p =>
      have units := admissible p mode
      have result := (modular_spec context route ell verification p mode units).2 (ell+1) (le_refl _) 0
      have same : (((normalized context route ell verification).getD (ell+1) []).getD 0 0 : ZMod p)=1 := by
        simpa [base] using result
      exact SEAEtaNewtonCanonical.canonical_value_eq p _ 1
        (canonical context route ell verification p (ell+1) mode units (le_refl _) 0)
        (by have valid := context.valid p mode; constructor <;> omega)
        (by simpa only [Int.cast_one] using same)

end Cryptopals.SEAEtaNormalizedCore
