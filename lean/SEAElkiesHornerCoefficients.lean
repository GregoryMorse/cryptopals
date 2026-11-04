import SEAElkiesHomogeneousHorner
import SchoofPairPowerMeaning

set_option autoImplicit false

/-! The literal descending traversal is the original ascending array.
Coefficient casts commute with every field embedding. The homogeneous
identity is valid at every affine specialization, including either sign. -/
namespace Cryptopals.SEAElkiesHornerCoefficients

open Polynomial SchoofTorsionRing SchoofIntBridge SchoofFixedCanonicalArrays
open SEAElkiesHomogeneousHorner

theorem descending_ascending {F : Type*} [CommRing F] (leading : F) (low : List F) :
    polynomialFromDescending leading low.reverse=fromCoefficients (low++[leading]) := by
  induction low with
  | nil => simp [polynomialFromDescending,fromCoefficients_cons,fromCoefficients_empty]
  | cons head tail ih =>
      simp only [List.reverse_cons,polynomialFromDescending,List.foldl_append,List.foldl_cons,List.foldl_nil] at *
      rw [ih]
      simp only [List.cons_append,fromCoefficients_cons]
      ring

theorem eval2_arrays {F K : Type*} [CommRing F] [CommRing K] (hom : F →+* K)
    (x : K) (values : List F) :
    (fromCoefficients values).eval₂ hom x=(fromCoefficients (values.map hom)).eval x := by
  induction values with
  | nil => simp [fromCoefficients_empty]
  | cons head tail ih => simp only [fromCoefficients_cons,List.map_cons,eval₂_add,eval₂_C,eval₂_mul,eval₂_X,
      eval_add,eval_C,eval_mul,eval_X,ih]

theorem cast_map_hom (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (values : List Int) :
    (castCoefficients p values).map hom=values.map (fun value : Int => (value:K)) := by
  induction values with
  | nil => rfl
  | cons head tail ih => simp [castCoefficients,ih]

theorem source_polynomial_eval (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x : K) (low : List Int) (leading : Int) :
    (denote p (low++[leading])).eval₂ hom x=
      (polynomialFromDescending (leading:K) (low.reverse.map (fun value : Int => (value:K)))).eval x := by
  unfold denote
  rw [eval2_arrays,cast_map_hom]
  rw [List.map_append,List.map_cons,List.map_nil]
  rw [← descending_ascending]
  simp

theorem ordinary_at (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x : K) (low : List Int) (leading : Int) :
    ordinaryHorner x (leading:K) (low.reverse.map (fun value : Int => (value:K)))=
      (denote p (low++[leading])).eval₂ hom x := by
  rw [source_polynomial_eval,polynomial_from_descending_eval]

theorem projective_value (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (X Z2 x : K) (low : List Int) (leading : Int)
    (coordinate : X=x*Z2) :
    (projectiveHorner X Z2 (leading:K) (low.reverse.map (fun value : Int => (value:K)))).2=
      Z2^low.length*(denote p (low++[leading])).eval₂ hom x := by
  have actual := congrArg Prod.snd (projective_foldl_scaled
    (low.reverse.map (fun value : Int => (value:K))) X Z2 x 1 (leading:K) coordinate)
  simpa only [projectiveHorner,List.length_map,List.length_reverse,_root_.one_mul,ordinary_at p hom x low leading] using actual

theorem zero_iff_root (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (X Z2 x : K) (low : List Int) (leading : Int)
    (coordinate : X=x*Z2) (nonzero : Z2≠0) :
    (projectiveHorner X Z2 (leading:K) (low.reverse.map (fun value : Int => (value:K)))).2=0 ↔
      (denote p (low++[leading])).eval₂ hom x=0 := by
  rw [projective_value p hom X Z2 x low leading coordinate]
  exact mul_eq_zero.trans (or_iff_right (pow_ne_zero _ nonzero))

private theorem zero_power_fold {K : Type*} [CommRing K] (X value : K) (coefficients : List K) :
    coefficients.foldl (projectiveStep X 0) (0,value)=(0,value*X^coefficients.length) := by
  induction coefficients generalizing value with
  | nil => simp
  | cons coefficient rest ih =>
      simp only [List.foldl_cons,projectiveStep,mul_zero,add_zero]
      rw [ih]
      simp only [List.length_cons,pow_succ]
      congr 1
      ring

theorem zero_denominator_value {K : Type*} [CommRing K]
    (X leading : K) (coefficients : List K) :
    (projectiveHorner X 0 leading coefficients).2=leading*X^coefficients.length := by
  cases coefficients with
  | nil => simp [projectiveHorner]
  | cons coefficient rest =>
      simp only [projectiveHorner,List.foldl_cons,projectiveStep,mul_zero,add_zero]
      rw [zero_power_fold]
      simp only [List.length_cons,pow_succ]
      ring

end Cryptopals.SEAElkiesHornerCoefficients
