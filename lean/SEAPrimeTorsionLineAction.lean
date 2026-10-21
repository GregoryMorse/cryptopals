import SEAPrimeProjectiveMatrixAction
import SEAPrimeFrobeniusBasisMatrix
import Mathlib.GroupTheory.SpecificGroups.Cyclic.Basic

set_option autoImplicit false

/-! Transport projective directions into actual prime-torsion
subgroups and show a represented Frobenius map sends each direction
into the line selected by the Atkin projective matrix action. -/
namespace Cryptopals.SEAPrimeTorsionLineAction

open SEAPrimeCyclicSubgroups SEAPrimeProjectiveLines
open SEAPrimeProjectiveMatrixAction SEAAtkinProjectiveCoordinate
open WeierstrassCurve WeierstrassCurve.Affine
open scoped Matrix

def coordinatePair {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    G →+ (ZMod ell × ZMod ell) where
  toFun point := ((coordinates point) 0, (coordinates point) 1)
  map_zero' := by ext <;> simp
  map_add' x y := by ext <;> simp

theorem coordinatePair_surjective {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    Function.Surjective (coordinatePair ell coordinates) := by
  intro pair
  refine ⟨coordinates.symm ![pair.1, pair.2], ?_⟩
  ext <;> simp [coordinatePair]

theorem coordinatePair_injective {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    Function.Injective (coordinatePair ell coordinates) := by
  intro x y same
  apply coordinates.injective
  funext i
  fin_cases i
  · exact congrArg Prod.fst same
  · exact congrArg Prod.snd same

noncomputable def coordinatePairEquiv {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    G ≃ (ZMod ell × ZMod ell) :=
  Equiv.ofBijective (coordinatePair ell coordinates)
    ⟨coordinatePair_injective ell coordinates,
      coordinatePair_surjective ell coordinates⟩

def torsionLine {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (s : Option (ZMod ell)) : AddSubgroup G :=
  (lineSubgroup (representative s).1 (representative s).2).comap
    (coordinatePair ell coordinates)

/-- Distinct projective coordinates index distinct actual torsion
subgroups; the norm product does not silently repeat a kernel. -/
theorem torsionLine_injective {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    Function.Injective (torsionLine ell coordinates) := by
  intro s t same
  apply canonical_line_injective
  apply AddSubgroup.ext
  intro pair
  obtain ⟨point, rfl⟩ := coordinatePair_surjective ell coordinates pair
  change point ∈ torsionLine ell coordinates s ↔
    point ∈ torsionLine ell coordinates t
  rw [same]

theorem indexed_torsion_lines_card {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) :
    Nat.card (Set.range (torsionLine ell coordinates)) = ell + 1 := by
  rw [← Nat.card_congr
    (Equiv.ofInjective (torsionLine ell coordinates)
      (torsionLine_injective ell coordinates))]
  simp

/-- Each indexed actual torsion kernel has exactly `ell` points. -/
theorem torsionLine_card {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (s : Option (ZMod ell)) :
    Nat.card (torsionLine ell coordinates s) = ell := by
  let e := (coordinatePairEquiv ell coordinates).subtypeEquiv
    (p := fun point => point ∈ torsionLine ell coordinates s)
    (q := fun pair => pair ∈
      lineSubgroup (representative s).1 (representative s).2)
    (fun point => Iff.rfl)
  have congruent : Nat.card (torsionLine ell coordinates s) =
      Nat.card (lineSubgroup (representative s).1
        (representative s).2) := Nat.card_congr e
  rw [congruent]
  exact prime_line_subgroup_card ell _ _ (representative_nonzero s)

theorem torsionLine_isAddCyclic {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (s : Option (ZMod ell)) :
    IsAddCyclic (torsionLine ell coordinates s) :=
  isAddCyclic_of_prime_card (torsionLine_card ell coordinates s)

theorem coordinatePair_of_represents
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (f : G →ₗ[ZMod ell] G)
    (a b c d : ZMod ell)
    (represents : ∀ point,
      coordinates (f point) =
        SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point)
    (point : G) :
    coordinatePair ell coordinates (f point) =
      matrixPairHom a b c d (coordinatePair ell coordinates point) := by
  ext
  · have h := congrFun (represents point) 0
    simpa [coordinatePair, matrixPairHom,
      SEAAtkinCompanion.matrix, Matrix.mulVec,
      dotProduct, Fin.sum_univ_two] using h
  · have h := congrFun (represents point) 1
    simpa [coordinatePair, matrixPairHom,
      SEAAtkinCompanion.matrix, Matrix.mulVec,
      dotProduct, Fin.sum_univ_two] using h

theorem represented_map_mem_torsionLine
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (f : G →ₗ[ZMod ell] G)
    (a b c d : ZMod ell)
    (represents : ∀ point,
      coordinates (f point) =
        SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point)
    (determinantNonzero : a*d-b*c ≠ 0)
    (s : Option (ZMod ell)) (point : G)
    (membership : point ∈ torsionLine ell coordinates s) :
    f point ∈ torsionLine ell coordinates
      (powerImage a b c d 1 s) := by
  have pairImage := coordinatePair_of_represents
    ell coordinates f a b c d represents point
  have mapped : matrixPairHom a b c d
      (coordinatePair ell coordinates point) ∈
        AddSubgroup.map (matrixPairHom a b c d)
          (coordinateLineEquiv (F := ZMod ell) s).1 := by
    exact ⟨coordinatePair ell coordinates point, membership, rfl⟩
  rw [canonical_line_matrix_action ell a b c d
    determinantNonzero s] at mapped
  change coordinatePair ell coordinates (f point) ∈
    (coordinateLineEquiv (F := ZMod ell)
      (powerImage a b c d 1 s)).1
  rw [pairImage]
  exact mapped

/-- The represented Frobenius permutes the complete cyclic kernel,
not just its chosen generator or a subset of the target kernel. -/
theorem represented_map_torsionLine
    {G : Type*} [AddCommGroup G]
    (ell : Nat) [Fact (Nat.Prime ell)] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (f : G →ₗ[ZMod ell] G)
    (a b c d : ZMod ell)
    (represents : ∀ point,
      coordinates (f point) =
        SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point)
    (determinantNonzero : a*d-b*c ≠ 0)
    (s : Option (ZMod ell)) :
    AddSubgroup.map f.toAddMonoidHom (torsionLine ell coordinates s) =
      torsionLine ell coordinates (powerImage a b c d 1 s) := by
  apply le_antisymm
  · intro q hq
    obtain ⟨point, membership, rfl⟩ := hq
    exact represented_map_mem_torsionLine ell coordinates f
      a b c d represents determinantNonzero s point membership
  · intro q hq
    have targetMembership : coordinatePair ell coordinates q ∈
        (coordinateLineEquiv (F := ZMod ell)
          (powerImage a b c d 1 s)).1 := hq
    rw [← canonical_line_matrix_action ell a b c d
      determinantNonzero s] at targetMembership
    obtain ⟨pair, pairMembership, pairImage⟩ := targetMembership
    let point : G := coordinates.symm ![pair.1, pair.2]
    have coordinatesPair : coordinatePair ell coordinates point = pair := by
      ext <;> simp [point, coordinatePair]
    have sourceMembership : point ∈ torsionLine ell coordinates s := by
      change coordinatePair ell coordinates point ∈
        (coordinateLineEquiv (F := ZMod ell) s).1
      rw [coordinatesPair]
      exact pairMembership
    have imagePair : coordinatePair ell coordinates (f point) =
        coordinatePair ell coordinates q := by
      rw [coordinatePair_of_represents ell coordinates f
        a b c d represents point, coordinatesPair]
      exact pairImage
    have imagePoint : f point = q := by
      apply coordinates.injective
      funext i
      fin_cases i
      · exact congrArg Prod.fst imagePair
      · exact congrArg Prod.snd imagePair
    exact ⟨point, sourceMembership, imagePoint⟩

/-- The actual geometric q-Frobenius maps each entire prime-torsion
kernel onto the kernel indexed by its chosen-basis matrix action. -/
theorem actual_frobenius_maps_torsionLine
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)] [NeZero ell]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    [DecidableEq K] [IsSepClosed K]
    (W : WeierstrassCurve.Affine (ZMod p)) [W.IsElliptic]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (s : Option (ZMod ell)) :
    AddSubgroup.map
      ((TauCeti.Isogeny.Hom.ofIsogeny
        (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell).toAddMonoidHom
      (torsionLine ell coordinates s) =
      torsionLine ell coordinates
        (SEAPrimeFrobeniusBasisMatrix.matrixProjectiveStep ell
          (SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates) s) := by
  let M := SEAPrimeFrobeniusBasisMatrix.actualMatrix W ell coordinates
  have det : M.det = (Nat.card (ZMod p) : ZMod ell) :=
    (SEAPrimeFrobeniusBasisMatrix.actualMatrix_trace_det
      W ell hEll coordinates).2
  have determinantNonzero :
      M 0 0 * M 1 1 - M 0 1 * M 1 0 ≠ 0 := by
    have nonzero : M.det ≠ 0 := by
      rw [det]
      exact SEAPrimeFrobeniusBasisMatrix.prime_field_card_nonzero
        p ell K hEll
    simpa only [Matrix.det_fin_two] using nonzero
  have represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) =
              SEAAtkinCompanion.matrix
                (M 0 0) (M 0 1) (M 1 0) (M 1 1) *ᵥ coordinates point := by
    intro point
    rw [SEAPrimeFrobeniusBasisMatrix.matrix_eq_entries]
    exact SEAPrimeFrobeniusBasisMatrix.actualMatrix_represents
      W ell coordinates point
  exact represented_map_torsionLine ell coordinates
    ((TauCeti.Isogeny.Hom.ofIsogeny
      (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell)
    (M 0 0) (M 0 1) (M 1 0) (M 1 1)
    represents determinantNonzero s

end Cryptopals.SEAPrimeTorsionLineAction
