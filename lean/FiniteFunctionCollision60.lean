import Mathlib.Data.Fintype.Card
import Mathlib.Data.Fintype.Prod
import Mathlib.Data.Fintype.Pi

set_option autoImplicit false

namespace Cryptopals.FiniteFunctionCollision60

variable {A B : Type} [Fintype A] [Fintype B] [DecidableEq A] [DecidableEq B]

private noncomputable def uncollide (a b : A)
    (pair : {f : A → B // f a = f b} × B) : A → B :=
  fun c => if c = b then pair.2 else pair.1.1 c

omit [Fintype A] [Fintype B] [DecidableEq B] in
private theorem uncollide_injective (a b : A) (hab : a ≠ b) :
    Function.Injective (uncollide (B := B) a b) := by
  intro x y h
  have hk : x.2 = y.2 := by
    have hAt := congrFun h b
    simpa only [uncollide, ↓reduceIte] using hAt
  have hAtA : x.1.1 a = y.1.1 a := by
    have hAt := congrFun h a
    simpa only [uncollide, hab, ↓reduceIte] using hAt
  have hf : x.1.1 = y.1.1 := by
    funext c
    by_cases hcb : c = b
    · subst c
      calc
        x.1.1 b = x.1.1 a := x.1.2.symm
        _ = y.1.1 a := hAtA
        _ = y.1.1 b := y.1.2
    · have hAt := congrFun h c
      simpa only [uncollide, hcb, ↓reduceIte] using hAt
  exact Prod.ext (Subtype.ext hf) hk

theorem collision_count_bound (a b : A) (hab : a ≠ b) :
    (Finset.univ.filter (fun f : A → B => f a = f b)).card * Fintype.card B ≤
      Fintype.card (A → B) := by
  classical
  have h := Fintype.card_le_of_injective (uncollide (B := B) a b)
    (uncollide_injective (B := B) a b hab)
  simpa [Fintype.card_subtype, Fintype.card_prod] using h

/-- Exact 256-bit marginal collision bound for a uniform finite function. -/
theorem collision_count_256 {I : Type} [Fintype I] [DecidableEq I]
    (left right : I) (different : left ≠ right) :
    (Finset.univ.filter (fun f : I → Fin (2 ^ 256) => f left = f right)).card *
      2 ^ 256 ≤ Fintype.card (I → Fin (2 ^ 256)) := by
  simpa only [Fintype.card_fin] using
    (collision_count_bound (B := Fin (2 ^ 256)) left right different)
/-- A collision at two distinct indices selected by a separate finite sample. -/
private noncomputable def dependentUncollide {X I O : Type} [DecidableEq I]
    (left right : X → I)
    (item : {p : X × (I → O) //
      left p.1 ≠ right p.1 ∧ p.2 (left p.1) = p.2 (right p.1)} × O) :
    X × (I → O) :=
  (item.1.1.1, fun i => if i = right item.1.1.1 then item.2 else item.1.1.2 i)

private theorem dependentUncollide_injective {X I O : Type} [DecidableEq I]
    (left right : X → I) : Function.Injective (dependentUncollide (O := O) left right) := by
  intro a b h
  rcases a with ⟨⟨⟨x, fx⟩, badX⟩, kx⟩
  rcases b with ⟨⟨⟨y, fy⟩, badY⟩, ky⟩
  have hxy : x = y := congrArg Prod.fst h
  subst y
  have hf : (fun i => if i = right x then kx else fx i) =
      (fun i => if i = right x then ky else fy i) := congrArg Prod.snd h
  have hk : kx = ky := by
    have hAt := congrFun hf (right x)
    simpa only [↓reduceIte] using hAt
  have hL : fx (left x) = fy (left x) := by
    have hAt := congrFun hf (left x)
    simpa only [badX.1, ↓reduceIte] using hAt
  have hfg : fx = fy := by
    funext i
    by_cases hi : i = right x
    · subst i
      exact badX.2.symm.trans (hL.trans badY.2)
    · have hAt := congrFun hf i
      simpa only [hi, ↓reduceIte] using hAt
  cases hfg
  cases hk
  rfl

theorem dependent_collision_count_bound {X I O : Type}
    [Fintype X] [Fintype I] [Fintype O] [DecidableEq I] [DecidableEq O]
    (left right : X → I) :
    (Finset.univ.filter (fun p : X × (I → O) =>
      left p.1 ≠ right p.1 ∧ p.2 (left p.1) = p.2 (right p.1))).card *
        Fintype.card O ≤ Fintype.card (X × (I → O)) := by
  classical
  have h := Fintype.card_le_of_injective
    (dependentUncollide (O := O) left right)
    (dependentUncollide_injective (O := O) left right)
  simpa [Fintype.card_subtype, Fintype.card_prod] using h
/-- A separate finite sample does not change the function collision rate. -/
private noncomputable def sideUncollide {X A B : Type} [DecidableEq A]
    (a b : A)
    (item : {p : (A → B) × X // p.1 a = p.1 b} × B) : (A → B) × X :=
  (uncollide a b (⟨item.1.1.1, item.1.2⟩, item.2), item.1.1.2)

private theorem sideUncollide_injective {X A B : Type} [DecidableEq A]
    (a b : A) (hab : a ≠ b) :
    Function.Injective (sideUncollide (X := X) (B := B) a b) := by
  intro x y h
  simp only [sideUncollide, Prod.mk.injEq] at h
  rcases h with ⟨hfirst, hside⟩
  have hinner : ((⟨x.1.1.1, x.1.2⟩ : {f : A → B // f a = f b}), x.2) =
      ((⟨y.1.1.1, y.1.2⟩ : {f : A → B // f a = f b}), y.2) := by
    apply uncollide_injective (B := B) a b hab
    exact hfirst
  have hfun : x.1.1.1 = y.1.1.1 :=
    congrArg Subtype.val (congrArg Prod.fst hinner)
  have hk : x.2 = y.2 :=
    congrArg (fun p : {f : A → B // f a = f b} × B => p.2) hinner
  exact Prod.ext (Subtype.ext (Prod.ext hfun hside)) hk

theorem side_collision_count_bound {X A B : Type}
    [Fintype X] [Fintype A] [Fintype B] [DecidableEq A] [DecidableEq B]
    (a b : A) (hab : a ≠ b) :
    (Finset.univ.filter (fun p : (A → B) × X => p.1 a = p.1 b)).card *
      Fintype.card B ≤ Fintype.card ((A → B) × X) := by
  classical
  have h := Fintype.card_le_of_injective (sideUncollide (X := X) (B := B) a b)
    (sideUncollide_injective (X := X) (B := B) a b hab)
  simpa [Fintype.card_subtype, Fintype.card_prod] using h
/-- Independent uniform finite functions for derivation and tagging. -/
abbrev TwoStageSample (Coordinate Order : Type) : Type :=
  (Coordinate → Fin (2 ^ 256)) ×
    ((Order × Fin (2 ^ 256)) → Fin (2 ^ 256))

theorem two_stage_first_collision_256 {Coordinate Order : Type}
    [Fintype Coordinate] [Fintype Order]
    [DecidableEq Coordinate] [DecidableEq Order]
    (left right : Coordinate) (different : left ≠ right) :
    (Finset.univ.filter (fun sample : TwoStageSample Coordinate Order =>
      sample.1 left = sample.1 right)).card * 2 ^ 256 ≤
        Fintype.card (TwoStageSample Coordinate Order) := by
  simpa only [TwoStageSample, Fintype.card_fin] using
    (side_collision_count_bound
      (X := (Order × Fin (2 ^ 256)) → Fin (2 ^ 256))
      (B := Fin (2 ^ 256)) left right different)

theorem two_stage_second_collision_256 {Coordinate Order : Type}
    [Fintype Coordinate] [Fintype Order]
    [DecidableEq Coordinate] [DecidableEq Order]
    (order : Order) (left right : Coordinate) :
    (Finset.univ.filter (fun sample : TwoStageSample Coordinate Order =>
      sample.1 left ≠ sample.1 right ∧
        sample.2 (order, sample.1 left) = sample.2 (order, sample.1 right))).card *
          2 ^ 256 ≤ Fintype.card (TwoStageSample Coordinate Order) := by
  let first : (Coordinate → Fin (2 ^ 256)) → Order × Fin (2 ^ 256) :=
    fun f => (order, f left)
  let second : (Coordinate → Fin (2 ^ 256)) → Order × Fin (2 ^ 256) :=
    fun f => (order, f right)
  have bound := dependent_collision_count_bound
    (X := Coordinate → Fin (2 ^ 256))
    (O := Fin (2 ^ 256)) first second
  simpa [TwoStageSample, first, second, Prod.mk.injEq] using bound
end Cryptopals.FiniteFunctionCollision60