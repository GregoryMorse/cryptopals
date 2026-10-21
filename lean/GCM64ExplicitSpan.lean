import GCM64GreedyWindow
import Mathlib.LinearAlgebra.Span.Basic

set_option autoImplicit false

/-! The Challenge 64 reference selector stores all subset XOR sums. Over
GF(2), membership in that finite set is exactly membership in the linear
span tested by the rank-greedy theorem. -/
namespace Cryptopals.GCM64ExplicitSpan

def step {V : Type*} [AddCommGroup V] [DecidableEq V]
    (sums : Finset V) (value : V) : Finset V :=
  sums ∪ sums.image (fun previous => previous + value)

def explicitSpan {V : Type*} [AddCommGroup V] [DecidableEq V]
    (values : List V) : Finset V :=
  values.foldl step {0}

private theorem zmod_two_cases (coefficient : ZMod 2) :
    coefficient = 0 ∨ coefficient = 1 := by
  fin_cases coefficient
  · exact Or.inl rfl
  · exact Or.inr rfl

theorem step_mem_iff {V : Type*} [AddCommGroup V] [Module (ZMod 2) V]
    [DecidableEq V] (sums : Finset V) (space : Submodule (ZMod 2) V)
    (exact : ∀ value, value ∈ sums ↔ value ∈ space)
    (direction value : V) :
    value ∈ step sums direction ↔
      value ∈ space ⊔ (ZMod 2) ∙ direction := by
  classical
  constructor
  · intro member
    rcases Finset.mem_union.mp member with old | shifted
    · apply Submodule.mem_sup.mpr
      exact ⟨value, (exact value).mp old, 0, (Submodule.span (ZMod 2) {direction}).zero_mem,
        by simp⟩
    · obtain ⟨previous, old, rfl⟩ := Finset.mem_image.mp shifted
      apply Submodule.mem_sup.mpr
      exact ⟨previous, (exact previous).mp old, direction,
        Submodule.mem_span_singleton_self direction, rfl⟩
  · intro member
    obtain ⟨previous, old, added, inDirection, rfl⟩ :=
      Submodule.mem_sup.mp member
    obtain ⟨coefficient, equal⟩ :=
      Submodule.mem_span_singleton.mp inDirection
    rcases zmod_two_cases coefficient with zero | one
    · subst coefficient
      simp only [zero_smul] at equal
      subst added
      simpa [step] using
        (Finset.mem_union_left
          (sums.image (fun prior => prior + direction))
          ((exact previous).mpr old))
    · subst coefficient
      simp only [one_smul] at equal
      subst added
      exact Finset.mem_union_right _
        (Finset.mem_image.mpr ⟨previous, (exact previous).mpr old, rfl⟩)

theorem fold_mem_iff_span {V : Type*} [AddCommGroup V]
    [Module (ZMod 2) V] [DecidableEq V]
    (values : List V) (sums : Finset V) (space : Submodule (ZMod 2) V)
    (exact : ∀ value, value ∈ sums ↔ value ∈ space) (target : V) :
    target ∈ values.foldl step sums ↔
      target ∈ space ⊔ Submodule.span (ZMod 2) (values.toFinset : Set V) := by
  induction values generalizing sums space with
  | nil => simpa using exact target
  | cons head tail ih =>
      have nextExact : ∀ value,
          value ∈ step sums head ↔ value ∈ space ⊔ (ZMod 2) ∙ head :=
        step_mem_iff sums space exact head
      have rest := ih (step sums head) (space ⊔ (ZMod 2) ∙ head)
        nextExact
      simpa only [List.foldl_cons, List.toFinset_cons, Finset.coe_insert,
        Submodule.span_insert, sup_assoc] using rest

theorem explicitSpan_mem_iff_span {V : Type*} [AddCommGroup V]
    [Module (ZMod 2) V] [DecidableEq V]
    (values : List V) (target : V) :
    target ∈ explicitSpan values ↔
      target ∈ Submodule.span (ZMod 2) (values.toFinset : Set V) := by
  have initial : ∀ value : V,
      value ∈ ({0} : Finset V) ↔ value ∈ (⊥ : Submodule (ZMod 2) V) := by
    intro value
    simp
  have result := fold_mem_iff_span values ({0} : Finset V)
    (⊥ : Submodule (ZMod 2) V) initial target
  simpa [explicitSpan] using result

/-- Mirrors the host fallback's set membership and update. The host retains
the associated source tweak whenever this scan inserts its public effect. -/
def explicitGreedy {V : Type*} [AddCommGroup V] [DecidableEq V]
    (selected sums : Finset V) : List V → Finset V
  | [] => selected
  | value :: rest =>
      if value ∈ sums then explicitGreedy selected sums rest
      else explicitGreedy (insert value selected) (step sums value) rest

theorem explicitGreedy_eq_greedy {V : Type*} [AddCommGroup V]
    [Module (ZMod 2) V] [DecidableEq V]
    (inputs : List V) (selected sums : Finset V)
    (exact : ∀ value, value ∈ sums ↔
      value ∈ Submodule.span (ZMod 2) (selected : Set V)) :
    explicitGreedy selected sums inputs =
      GCM64GreedyWindow.greedy (K := ZMod 2) selected inputs := by
  induction inputs generalizing selected sums with
  | nil => rfl
  | cons value rest ih =>
      by_cases member : value ∈ sums
      · have inSpan := (exact value).mp member
        simp only [explicitGreedy, member, ite_true,
          GCM64GreedyWindow.greedy, inSpan]
        exact ih selected sums exact
      · have outside : value ∉
            Submodule.span (ZMod 2) (selected : Set V) := by
          intro inSpan
          exact member ((exact value).mpr inSpan)
        have nextExact : ∀ next,
            next ∈ step sums value ↔
              next ∈ Submodule.span (ZMod 2)
                ((insert value selected : Finset V) : Set V) := by
          intro next
          have source := step_mem_iff sums
            (Submodule.span (ZMod 2) (selected : Set V))
            exact value next
          simpa only [Finset.coe_insert, Submodule.span_insert,
            sup_comm] using source
        simp only [explicitGreedy, member, ite_false,
          GCM64GreedyWindow.greedy, outside]
        exact ih (insert value selected) (step sums value) nextExact

theorem explicitGreedy_finds_seventeen
    {V W : Type*} [AddCommGroup V] [Module (ZMod 2) V]
    [DecidableEq V] [AddCommGroup W] [Module (ZMod 2) W]
    [DecidableEq W]
    (effect : V →ₗ[ZMod 2] W) (basis : List V)
    (witness : Fin 17 → V)
    (covered : ∀ index,
      witness index ∈ Submodule.span (ZMod 2) (basis.toFinset : Set V))
    (independent : LinearIndependent (ZMod 2) (effect ∘ witness)) :
    17 ≤ (explicitGreedy ∅ {0} (basis.map effect)).card := by
  have initial : ∀ value : W, value ∈ ({0} : Finset W) ↔
      value ∈ Submodule.span (ZMod 2) ((∅ : Finset W) : Set W) := by
    intro value
    simp
  rw [explicitGreedy_eq_greedy (basis.map effect) ∅ {0} initial]
  exact GCM64GreedyWindow.greedy_linear_image_finds_seventeen
    effect basis witness covered independent

theorem explicitGreedy_independent {V : Type*} [AddCommGroup V]
    [Module (ZMod 2) V] [DecidableEq V]
    (inputs : List V) (selected sums : Finset V)
    (exact : ∀ value, value ∈ sums ↔
      value ∈ Submodule.span (ZMod 2) (selected : Set V))
    (initial : LinearIndepOn (ZMod 2) id (selected : Set V)) :
    LinearIndepOn (ZMod 2) id
      (explicitGreedy selected sums inputs : Set V) := by
  rw [explicitGreedy_eq_greedy inputs selected sums exact]
  exact GCM64GreedyWindow.greedy_independent selected inputs initial

end Cryptopals.GCM64ExplicitSpan
