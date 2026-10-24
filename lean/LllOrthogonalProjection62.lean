import LllProjectionLoop62
import Mathlib.LinearAlgebra.Span.Basic
import Mathlib.Data.List.Pairwise

set_option autoImplicit false

/-! Projection against an ordered orthogonal prefix: every old direction
is removed, the span is preserved, and an independent new row cannot have
a zero residual. These statements concern rational vectors only. -/
namespace Cryptopals.LllOrthogonalProjection62

open LllGramSchmidtUpdates62 LllProjectionLoop62

def spanRows {n : Nat} (rows : List (Vector n)) : Submodule Rat (Vector n) :=
  Submodule.span Rat {v | v ∈ rows}

def Orthogonal {n : Nat} (rows : List (Vector n)) : Prop :=
  rows.Pairwise (fun u v => u ⬝ᵥ v = 0)

theorem span_rows_append {n : Nat} (first second : List (Vector n)) :
    spanRows (first ++ second) = spanRows first ⊔ spanRows second := by
  unfold spanRows
  rw [← Submodule.span_union]
  congr 1
  ext v
  simp

theorem weighted_sum_mem {n : Nat} (rows : List (Vector n))
    (weights : Vector n → Rat) (space : Submodule Rat (Vector n))
    (contained : ∀ u ∈ rows, u ∈ space) :
    (rows.map (fun u => weights u • u)).sum ∈ space := by
  induction rows with
  | nil => simp
  | cons u us ih =>
    simp only [List.map_cons, List.sum_cons]
    apply space.add_mem
    · exact space.smul_mem _ (contained u (List.mem_cons_self))
    · exact ih (fun v member => contained v (List.mem_cons_of_mem _ member))

theorem projection_difference_mem {n : Nat} (original : Vector n)
    (previous : List (Vector n)) :
    original - projectLoop original previous original ∈ spanRows previous := by
  rw [project_loop_value, sub_sub_cancel]
  exact weighted_sum_mem previous (coefficient original) _
    (fun u member => Submodule.subset_span member)

theorem projection_span {n : Nat} (original : Vector n) (previous : List (Vector n)) :
    spanRows (previous ++ [projectLoop original previous original]) =
      spanRows (previous ++ [original]) := by
  have mono (v : Vector n) : spanRows previous ≤ spanRows (previous ++ [v]) := by
    rw [span_rows_append]
    exact le_sup_left
  have originalMember : original ∈ spanRows (previous ++ [original]) :=
    Submodule.subset_span (by simp)
  have projectedMember : projectLoop original previous original ∈
      spanRows (previous ++ [projectLoop original previous original]) :=
    Submodule.subset_span (by simp)
  have difference := projection_difference_mem original previous
  apply le_antisymm
  · apply Submodule.span_le.mpr
    intro v member
    rcases List.mem_append.mp member with old | fresh
    · exact mono original (Submodule.subset_span old)
    · have equal : v = projectLoop original previous original := by simpa using fresh
      subst v
      have result := (spanRows (previous ++ [original])).sub_mem originalMember
        (mono original difference)
      rw [sub_sub_cancel] at result
      exact result
  · apply Submodule.span_le.mpr
    intro v member
    rcases List.mem_append.mp member with old | fresh
    · exact mono _ (Submodule.subset_span old)
    · have equal : v = original := by simpa using fresh
      subst v
      have result := (spanRows (previous ++ [projectLoop original previous original])).add_mem
        (mono _ difference) projectedMember
      rw [sub_add_cancel] at result
      exact result

theorem independent_residual_nonzero {n : Nat} (original : Vector n)
    (previous : List (Vector n)) (independent : original ∉ spanRows previous) :
    projectLoop original previous original ≠ 0 := by
  intro zero
  have difference := projection_difference_mem original previous
  rw [zero, sub_zero] at difference
  exact independent difference

theorem independent_residual_positive {n : Nat} (original : Vector n)
    (previous : List (Vector n)) (independent : original ∉ spanRows previous) :
    0 < norm (projectLoop original previous original) := by
  exact (norm_positive_iff _).mpr (independent_residual_nonzero original previous independent)

theorem projection_loop_orthogonal {n : Nat} (original state : Vector n)
    (previous : List (Vector n)) (orthogonal : Orthogonal previous)
    (nonzero : ∀ u ∈ previous, norm u ≠ 0)
    (dots : ∀ u ∈ previous, state ⬝ᵥ u = original ⬝ᵥ u) :
    ∀ u ∈ previous, projectLoop original previous state ⬝ᵥ u = 0 := by
  induction previous generalizing state with
  | nil => simp
  | cons u us ih =>
    obtain ⟨headOrthogonal, tailOrthogonal⟩ := List.pairwise_cons.mp orthogonal
    have tailNonzero : ∀ v ∈ us, norm v ≠ 0 :=
      fun v member => nonzero v (List.mem_cons_of_mem _ member)
    have headDot : residual state u (coefficient original u) ⬝ᵥ u = 0 := by
      have sameCoefficient : coefficient original u = coefficient state u := by
        unfold coefficient
        rw [dots u List.mem_cons_self]
      rw [sameCoefficient]
      exact projection_orthogonal state u (nonzero u List.mem_cons_self)
    have newDots : ∀ v ∈ us,
        residual state u (coefficient original u) ⬝ᵥ v = original ⬝ᵥ v := by
      intro v member
      simp only [residual, sub_dotProduct, smul_dotProduct, smul_eq_mul,
        headOrthogonal v member, mul_zero, sub_zero]
      exact dots v (List.mem_cons_of_mem _ member)
    have tailResult := ih (residual state u (coefficient original u))
      tailOrthogonal tailNonzero newDots
    intro v member
    rcases List.mem_cons.mp member with same | tail
    · subst v
      rw [projectLoop, project_loop_dot_unchanged]
      · exact headDot
      · intro w hw
        exact (dotProduct_comm w u).trans (headOrthogonal w hw)
    · exact tailResult v tail

theorem projected_row_orthogonal {n : Nat} (original : Vector n)
    (previous : List (Vector n)) (orthogonal : Orthogonal previous)
    (nonzero : ∀ u ∈ previous, norm u ≠ 0) :
    ∀ u ∈ previous, projectLoop original previous original ⬝ᵥ u = 0 := by
  exact projection_loop_orthogonal original original previous orthogonal nonzero
    (fun _ _ => rfl)

theorem append_projected_orthogonal {n : Nat} (original : Vector n)
    (previous : List (Vector n)) (orthogonal : Orthogonal previous)
    (nonzero : ∀ u ∈ previous, norm u ≠ 0) :
    Orthogonal (previous ++ [projectLoop original previous original]) := by
  rw [Orthogonal, List.pairwise_append]
  refine ⟨orthogonal, by simp, ?_⟩
  intro u member v fresh
  have equal : v = projectLoop original previous original := by simpa using fresh
  subst v
  exact (dotProduct_comm _ _).trans (projected_row_orthogonal original previous
    orthogonal nonzero u member)

end Cryptopals.LllOrthogonalProjection62
