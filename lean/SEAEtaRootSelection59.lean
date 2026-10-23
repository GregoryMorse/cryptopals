import SEAEtaGeneratedRows59
import Mathlib.FieldTheory.Finite.Basic

set_option autoImplicit false
set_option maxHeartbeats 1400000

/-! The finite linear/quadratic eta-root branches. Both discriminant
signs are retained, duplicates are removed without losing a root, and
every selected source-gcd root is a root of the generated eta fiber.
A missing/exhausted square-root search remains an explicit fallback. -/
namespace Cryptopals.SEAEtaRootSelection59

open Polynomial SchoofTorsionRing SchoofIntBridge SEAEtaGeneratedRows59

theorem source_gcd_root_iff (p : Nat) [Fact (Nat.Prime p)]
    (left right : List Int) (x : ZMod p) :
    (fromCoefficients (castCoefficients p (sourceMonicGcd p left right))).IsRoot x ↔
      (fromCoefficients (castCoefficients p left)).IsRoot x ∧
      (fromCoefficients (castCoefficients p right)).IsRoot x := by
  have scaledRoot :
      (fromCoefficients (castCoefficients p (sourceMonicGcd p left right))).IsRoot x ↔
        (EuclideanDomain.gcd (fromCoefficients (castCoefficients p right))
          (fromCoefficients (castCoefficients p left))).IsRoot x := by
    rcases sourceMonicGcd_spec p left right with ⟨zero,gcdZero⟩ | ⟨_,scalar,nonzero,scaled⟩
    · rw [zero,gcdZero]
    · rw [scaled]
      simp only [Polynomial.IsRoot,Polynomial.eval_mul,Polynomial.eval_C,mul_eq_zero,
        nonzero,or_false]
  rw [scaledRoot,Polynomial.isRoot_gcd_iff_isRoot_left_right,and_comm]

theorem frobenius_gcd_roots (p : Nat) [Fact (Nat.Prime p)] (fiber : (ZMod p)[X]) (x : ZMod p) :
    (EuclideanDomain.gcd fiber (X^p-X)).IsRoot x ↔ fiber.IsRoot x := by
  rw [Polynomial.isRoot_gcd_iff_isRoot_left_right]
  have frobenius : (X^p-X : (ZMod p)[X]).IsRoot x := by
    simp only [Polynomial.IsRoot,Polynomial.eval_sub,Polynomial.eval_pow,Polynomial.eval_X,
      ZMod.pow_card,sub_self]
  simp only [frobenius,and_true]

theorem linear_root_iff {F : Type*} [Field F] (c x : F) :
    x+c=0 ↔ x∈([-c] : List F) := by
  simp only [List.mem_singleton]
  exact add_eq_zero_iff_eq_neg

def quadraticCandidates {F : Type*} [Field F] [DecidableEq F] (b root : F) : List F :=
  [(-b-root)/2,(-b+root)/2].eraseDups

theorem quadratic_roots_iff {F : Type*} [Field F] [DecidableEq F] [NeZero (2:F)]
    (b c root x : F) (rootLaw : root^2=b^2-4*c) :
    x^2+b*x+c=0 ↔ x∈quadraticCandidates b root := by
  simp only [quadraticCandidates,List.mem_eraseDups,List.mem_cons,List.not_mem_nil,or_false]
  constructor
  · intro equation
    have squared : (2*x+b)^2=root^2 := by
      rw [rootLaw]
      linear_combination 4*equation
    obtain same | opposite := (sq_eq_sq_iff_eq_or_eq_neg).mp squared
    · right
      apply (eq_div_iff (NeZero.ne (2:F))).mpr
      linear_combination same
    · left
      apply (eq_div_iff (NeZero.ne (2:F))).mpr
      linear_combination opposite
  · rintro (rfl | rfl) <;> field_simp [NeZero.ne (2:F)] <;> linear_combination rootLaw

theorem quadratic_candidates_bound {F : Type*} [Field F] [DecidableEq F] (b root : F) :
    (quadraticCandidates b root).length ≤ 2 := by
  by_cases same : (-b-root)/2=(-b+root)/2
  · simp [quadraticCandidates,List.eraseDups_cons,same]
  · simp [quadraticCandidates,List.eraseDups_cons,Ne.symm same]

theorem quadratic_zero_discriminant_singleton {F : Type*} [Field F] [DecidableEq F] (b : F) :
    quadraticCandidates b 0=[-b/2] := by
  simp [quadraticCandidates,List.eraseDups_cons]

theorem selected_generated_root (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    [Fact (Nat.Prime ell)] (admissible : ell+1 < p) (integerRelation : Bool)
    (j : Int) (difference : List Int) (x : ZMod p)
    (selected : (fromCoefficients (castCoefficients p (sourceMonicGcd p
      (generatedCells p ell terms integerRelation j) difference))).IsRoot x) :
    (SEAEtaUniversalNewton59.fiber ell terms (j:ZMod p)).IsRoot x := by
  have original := ((source_gcd_root_iff p _ difference x).mp selected).1
  rwa [generated_cells_denote_fiber p ell terms admissible] at original

theorem selected_linear_generated_root (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    [Fact (Nat.Prime ell)] (admissible : ell+1 < p) (integerRelation : Bool)
    (j c : Int) (difference : List Int)
    (linear : sourceMonicGcd p (generatedCells p ell terms integerRelation j) difference=[c,1]) :
    (SEAEtaUniversalNewton59.fiber ell terms (j:ZMod p)).IsRoot (-(c:ZMod p)) := by
  apply selected_generated_root p ell terms admissible integerRelation j difference
  rw [linear]
  simp [Polynomial.IsRoot,castCoefficients,fromCoefficients_cons,fromCoefficients_empty]

theorem selected_quadratic_generated_root (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    [Fact (Nat.Prime ell)] [NeZero (2:ZMod p)]
    (admissible : ell+1 < p) (integerRelation : Bool)
    (j c b : Int) (difference : List Int)
    (quadratic : sourceMonicGcd p (generatedCells p ell terms integerRelation j) difference=[c,b,1])
    (root x : ZMod p) (rootLaw : root^2=(b:ZMod p)^2-4*(c:ZMod p))
    (candidate : x∈quadraticCandidates (b:ZMod p) root) :
    (SEAEtaUniversalNewton59.fiber ell terms (j:ZMod p)).IsRoot x := by
  apply selected_generated_root p ell terms admissible integerRelation j difference
  rw [quadratic]
  have equation := (quadratic_roots_iff (b:ZMod p) (c:ZMod p) root x rootLaw).mpr candidate
  simp only [Polynomial.IsRoot,castCoefficients,Int.cast_one,
    fromCoefficients_cons,fromCoefficients_empty,Polynomial.eval_add,Polynomial.eval_C,
    Polynomial.eval_mul,Polynomial.eval_X,mul_zero,add_zero,_root_.mul_one]
  linear_combination equation

end Cryptopals.SEAEtaRootSelection59
