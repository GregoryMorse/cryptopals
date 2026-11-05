import SEAElkiesRootExtractionWork
import SEAElkiesQuadraticRootMeaning
import SchoofFixedCanonicalArrays

set_option autoImplicit false
set_option Elab.async false

/-! Exact semantics of the array dispatcher. Literal monic linear and
quadratic shapes are derived by the preceding gcd proof when this module
is composed with the parent. Neither shape is a premise of its cost bound. -/
namespace Cryptopals.SEAElkiesRootExtractionMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofFixedCanonicalArrays
open SEAElkiesRootExtractionWork

theorem returned_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (returned : (compute csharp p values).value=some roots) : SchoofCanonicalCoefficients.Canonical p roots := by
  rcases returned_cases csharp p values roots returned with ⟨_,actual⟩|⟨_,quadratic⟩
  · rw [actual]
    intro value member
    have equal := List.mem_singleton.mp member
    rw [equal]
    exact linear_canonical csharp p (Fact.out : Nat.Prime p).pos _
  · exact SEAElkiesQuadraticRootMeaning.returned_canonical csharp p _ _ roots quadratic

theorem returned_ordered (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (returned : (compute csharp p values).value=some roots) : roots.SortedLT := by
  rcases returned_cases csharp p values roots returned with ⟨_,actual⟩|⟨_,quadratic⟩
  · rw [actual]
    exact List.Pairwise.sortedLT (by simp)
  · exact SEAElkiesQuadraticRootMeaning.returned_ordered csharp p _ _ roots quadratic

theorem returned_nodup (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (returned : (compute csharp p values).value=some roots) : roots.Nodup :=
  (returned_ordered csharp p values roots returned).nodup

theorem returned_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (returned : (compute csharp p values).value=some roots) : roots.length≤2 ∧ roots≠[] := by
  rcases returned_cases csharp p values roots returned with ⟨_,actual⟩|⟨_,quadratic⟩
  · rw [actual]
    exact ⟨by simp,by simp⟩
  · exact SEAElkiesQuadraticRootMeaning.returned_length csharp p _ _ roots quadratic

theorem returned_bits (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (returned : (compute csharp p values).value=some roots) : SEASeriesReductionWork.Bounded roots p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size
    (returned_canonical csharp p values roots returned value member) (Nat.le_refl _)

theorem eval_linear (p : Nat) [Fact (Nat.Prime p)] (constant : Int) (x : ZMod p) :
    Polynomial.eval x (denote p [constant,1])=x+(constant : ZMod p) := by
  simp [denote,castCoefficients,fromCoefficients_cons,fromCoefficients_empty,add_comm]

theorem eval_quadratic (p : Nat) [Fact (Nat.Prime p)] (constant linear : Int) (x : ZMod p) :
    Polynomial.eval x (denote p [constant,linear,1])=x^2+(linear : ZMod p)*x+(constant : ZMod p) := by
  simp only [denote,castCoefficients,Int.cast_one,
    fromCoefficients_cons,fromCoefficients_empty,Polynomial.eval_add,Polynomial.eval_C,
    Polynomial.eval_mul,Polynomial.eval_X,mul_zero,add_zero,_root_.mul_one]
  ring

theorem returned_root_set (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (large : 2<p) (values roots : List Int)
    (linearShape : values.length=2 → ∃ constant,values=[constant,1])
    (quadraticShape : values.length=3 → ∃ constant linear,values=[constant,linear,1])
    (returned : (compute csharp p values).value=some roots) (x : ZMod p) :
    x∈castCoefficients p roots ↔ (denote p values).IsRoot x := by
  rcases returned_cases csharp p values roots returned with ⟨length,actual⟩|⟨length,quadratic⟩
  · obtain ⟨constant,shape⟩ := linearShape length
    rw [shape] at actual ⊢
    simp only [List.getD_cons_zero] at actual
    rw [actual]
    change x∈[(linearRoot csharp p constant : ZMod p)] ↔ Polynomial.eval x (denote p [constant,1])=0
    rw [linear_field csharp p (Fact.out : Nat.Prime p).pos,eval_linear,List.mem_singleton]
    exact add_eq_zero_iff_eq_neg.symm
  · obtain ⟨constant,linear,shape⟩ := quadraticShape length
    rw [shape] at quadratic ⊢
    simp only [List.getD_cons_zero,List.getD_cons_succ] at quadratic
    change x∈castCoefficients p roots ↔ Polynomial.eval x (denote p [constant,linear,1])=0
    rw [eval_quadratic]
    exact SEAElkiesQuadraticRootMeaning.returned_root_set csharp p large constant linear roots quadratic x

theorem canonical_cast_nodup (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (canonical : SchoofCanonicalCoefficients.Canonical p values) (nodup : values.Nodup) :
    (castCoefficients p values).Nodup := by
  induction values with
  | nil => simp [castCoefficients]
  | cons head tail ih =>
      have parts := List.nodup_cons.mp nodup
      have tailCanonical : SchoofCanonicalCoefficients.Canonical p tail :=
        fun value member => canonical value (List.mem_cons_of_mem head member)
      change ((head : ZMod p)::castCoefficients p tail).Nodup
      refine List.nodup_cons.mpr ⟨?_,ih tailCanonical parts.2⟩
      intro member
      rw [SEAElkiesQuadraticRootMeaning.cast_coefficients_map] at member
      obtain ⟨value,inTail,equal⟩ := List.mem_map.mp member
      have same := (ZMod.intCast_eq_intCast_iff' value head p).mp equal
      have first := tailCanonical value inTail
      have second := canonical head List.mem_cons_self
      rw [Int.emod_eq_of_lt first.1 first.2,Int.emod_eq_of_lt second.1 second.2] at same
      exact parts.1 (same ▸ inTail)

end Cryptopals.SEAElkiesRootExtractionMeaning
