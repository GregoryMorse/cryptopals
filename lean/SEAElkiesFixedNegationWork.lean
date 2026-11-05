import SEAElkiesFixedPowerWork
import SEAFieldScalarWork
import SEAEtaTrimWork

set_option autoImplicit false
set_option Elab.async false

/-! The separately executed negation of literal X. Python normalizes each
signed cell with a Euclidean remainder; C# retains its signed remainder,
zero/sign check and conditional addition. Trimming and copying are paid
even though this small output has no trailing zero in a prime field. -/
namespace Cryptopals.SEAElkiesFixedNegationWork

open Polynomial SchoofCrtStepWork SchoofIntBridge SchoofTorsionRing
open SchoofFixedCanonicalArrays SchoofCanonicalCoefficients SEAFieldScalarWork

structure Report where
  value : List Int
  work : Nat

def reduced (csharp : Bool) (p : Nat) : List Int := [normalize csharp p 0,normalize csharp p (-1)]

def compute (csharp : Bool) (p : Nat) : Report :=
  let trimmed := SEAEtaTrimWork.compute (reduced csharp p)
  ⟨trimmed.values,charge (-1) 0+charge (-1) 1+normalizeCost csharp p 0+normalizeCost csharp p (-1)+trimmed.work+10⟩

def budget (p : Nat) : Nat := 13+2*normalizeBudget p 1+SEAEtaTrimWork.budget 2 p.size+10

theorem reduced_length (csharp : Bool) (p : Nat) : (reduced csharp p).length=2 := rfl

theorem reduced_bits (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    SEASeriesReductionWork.Bounded (reduced csharp p) p.size := by
  intro value member
  simp only [reduced,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl|rfl
  · exact normalize_bits csharp p (Fact.out : Nat.Prime p).pos _
  · exact normalize_bits csharp p (Fact.out : Nat.Prime p).pos _

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    (compute csharp p).work ≤ budget p := by
  have first := normalize_complete_cost csharp p 1 (Fact.out : Nat.Prime p).pos 0 (by decide)
  have second := normalize_complete_cost csharp p 1 (Fact.out : Nat.Prime p).pos (-1) (by decide)
  have trimmed := SEAEtaTrimWork.complete_cost (reduced csharp p) p.size (reduced_bits csharp p)
  rw [reduced_length] at trimmed
  have negations : charge (-1) 0+charge (-1) 1=13 := by decide
  unfold compute budget
  dsimp only
  rw [negations]
  omega

theorem value_exact (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    (compute csharp p).value=sourceIntegerNeg p [0,1] := by
  change (SEAEtaTrimWork.compute (reduced csharp p)).values=_
  rw [SEAEtaTrimWork.values_exact,SEAEtaTrim.trim_exact]
  unfold sourceIntegerNeg
  congr 1
  simp only [reduced,reduceIntegerCoefficients,List.map_cons,List.map_nil,neg_zero,
    normalize_exact csharp p (Fact.out : Nat.Prime p).pos]

theorem output_normalized (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    normalizeFieldArray p (compute csharp p).value=(compute csharp p).value := by
  rw [value_exact]
  exact SchoofPolynomialArrayBounds.source_neg_canonical p [0,1]

theorem output_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    Canonical p (compute csharp p).value :=
  SchoofPolynomialArrayBounds.canonical_cells p (Fact.out : Nat.Prime p).pos _ (output_normalized csharp p)

theorem output_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] : (compute csharp p).value.length ≤ 2 := by
  rw [value_exact]
  exact SchoofPolynomialArrayBounds.source_neg_length p [0,1]

theorem polynomial_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] :
    denote p (compute csharp p).value=-(X : (ZMod p)[X]) := by
  change fromCoefficients (castCoefficients p (compute csharp p).value)=_
  rw [value_exact,sourceIntegerNeg_correct]
  change -(denote p [0,1])=-X
  rw [SEAElkiesFixedPowerWork.seed_polynomial]

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] : (compute false p).value=(compute true p).value := by
  rw [value_exact,value_exact]

end Cryptopals.SEAElkiesFixedNegationWork
