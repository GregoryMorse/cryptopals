import SEAAtkinProjectiveCoordinate
import SEAPrimeCyclicSubgroups

set_option autoImplicit false

/-! The projective action of an actual additive automorphism of a chosen
prime-torsion basis.  This part is uniform in the auxiliary prime; the
geometric existence and identification of the curve's basis remain
separate. -/
namespace Cryptopals.SEAPrimeProjectiveMatrixAction

open SEAPrimeProjectiveLines SEAPrimeCyclicSubgroups
open SEAAtkinProjectiveCoordinate

def matrixPairHom {F : Type*} [Field F] (a b c d : F) :
    (F × F) →+ (F × F) where
  toFun v := (a * v.1 + b * v.2, c * v.1 + d * v.2)
  map_zero' := by ext <;> simp
  map_add' v w := by ext <;> simp [mul_add, add_assoc, add_left_comm]

theorem matrixPairHom_smul {F : Type*} [Field F]
    (a b c d t : F) (v : F × F) :
    matrixPairHom a b c d (t * v.1, t * v.2) =
      (t * (matrixPairHom a b c d v).1,
       t * (matrixPairHom a b c d v).2) := by
  ext <;> simp [matrixPairHom] <;> ring

theorem map_lineSubgroup {F : Type*} [Field F]
    (a b c d x y : F) :
    AddSubgroup.map (matrixPairHom a b c d) (lineSubgroup x y) =
      lineSubgroup (a*x+b*y) (c*x+d*y) := by
  ext v
  constructor
  · rintro ⟨w, ⟨t, rfl⟩, rfl⟩
    refine ⟨t, ?_⟩
    exact matrixPairHom_smul a b c d t (x,y)
  · rintro ⟨t, rfl⟩
    refine ⟨(t*x,t*y), ⟨t, rfl⟩, ?_⟩
    exact matrixPairHom_smul a b c d t (x,y)

theorem powerImage_one_eq_coordinate (ell : Nat) [Fact (Nat.Prime ell)]
    (a b c d : ZMod ell) (s : Option (ZMod ell)) :
    powerImage a b c d 1 s =
      coordinate
        (a * (representative s).1 + b * (representative s).2)
        (c * (representative s).1 + d * (representative s).2) := by
  simp [powerImage, SEAAtkinCompanion.matrix, Matrix.mulVec]

theorem canonical_line_matrix_action (ell : Nat) [Fact (Nat.Prime ell)]
    (a b c d : ZMod ell) (determinantNonzero : a*d-b*c ≠ 0)
    (s : Option (ZMod ell)) :
    AddSubgroup.map (matrixPairHom a b c d)
      (coordinateLineEquiv (F := ZMod ell) s).1 =
        (coordinateLineEquiv (F := ZMod ell)
          (powerImage a b c d 1 s)).1 := by
  let x := a * (representative s).1 + b * (representative s).2
  let y := c * (representative s).1 + d * (representative s).2
  have nonzero : x ≠ 0 ∨ y ≠ 0 := by
    simpa [x, y, SEAAtkinCompanion.matrix,
      Matrix.mulVec, dotProduct, Fin.sum_univ_two] using
      (power_image_nonzero a b c d 1 s determinantNonzero)
  rw [powerImage_one_eq_coordinate ell]
  change AddSubgroup.map (matrixPairHom a b c d)
      (lineSubgroup (representative s).1 (representative s).2) =
        lineSubgroup (representative (coordinate x y)).1
          (representative (coordinate x y)).2
  rw [map_lineSubgroup]
  exact (lineSubgroup_eq_iff_sameLine x y _ _ nonzero).mpr
    (by obtain ⟨t, ht, hx, hy⟩ := normalize x y nonzero
        exact ⟨t, ht, hx, hy⟩)

/-- Additive automorphisms over a prime field are linear over that field.
The columns are the images of the two canonical basis vectors. -/
theorem addEquiv_pair_matrix (ell : Nat) [Fact (Nat.Prime ell)]
    (e : (ZMod ell × ZMod ell) ≃+ (ZMod ell × ZMod ell))
    (v : ZMod ell × ZMod ell) :
    e v = matrixPairHom
      (e (1,0)).1 (e (0,1)).1
      (e (1,0)).2 (e (0,1)).2 v := by
  have split : v = v.1 • (1,0) + v.2 • (0,1) := by
    ext <;> simp
  rw [split, e.map_add, ZMod.map_smul e, ZMod.map_smul e]
  ext <;> simp [matrixPairHom, Prod.smul_mk, smul_eq_mul] <;> ring

theorem addEquiv_pair_matrix_det_nonzero (ell : Nat)
    [Fact (Nat.Prime ell)]
    (e : (ZMod ell × ZMod ell) ≃+ (ZMod ell × ZMod ell)) :
    (e (1,0)).1 * (e (0,1)).2 -
      (e (0,1)).1 * (e (1,0)).2 ≠ 0 := by
  let a := (e (1,0)).1
  let b := (e (0,1)).1
  let c := (e (1,0)).2
  let d := (e (0,1)).2
  let M := SEAAtkinCompanion.matrix a b c d
  have injectiveVector : Function.Injective M.mulVec := by
    intro v w equal
    have pairEqual : matrixPairHom a b c d (v 0, v 1) =
        matrixPairHom a b c d (w 0, w 1) := by
      ext
      · have h := congrFun equal 0
        simpa [M, SEAAtkinCompanion.matrix, Matrix.mulVec,
          dotProduct, Fin.sum_univ_two, matrixPairHom] using h
      · have h := congrFun equal 1
        simpa [M, SEAAtkinCompanion.matrix, Matrix.mulVec,
          dotProduct, Fin.sum_univ_two, matrixPairHom] using h
    have same := e.injective (calc
      e (v 0, v 1) = matrixPairHom a b c d (v 0, v 1) :=
        addEquiv_pair_matrix ell e _
      _ = matrixPairHom a b c d (w 0, w 1) := pairEqual
      _ = e (w 0, w 1) := (addEquiv_pair_matrix ell e _).symm)
    funext i
    fin_cases i
    · exact congrArg Prod.fst same
    · exact congrArg Prod.snd same
  have unit : IsUnit M := Matrix.mulVec_injective_iff_isUnit.mp injectiveVector
  have detUnit : IsUnit M.det := (Matrix.isUnit_iff_isUnit_det M).mp unit
  simpa [M, a, b, c, d, SEAAtkinCompanion.matrix,
    Matrix.det_fin_two] using detUnit.ne_zero

theorem addEquiv_coordinate_line_action (ell : Nat)
    [Fact (Nat.Prime ell)]
    (e : (ZMod ell × ZMod ell) ≃+ (ZMod ell × ZMod ell))
    (s : Option (ZMod ell)) :
    AddSubgroup.map (e : (ZMod ell × ZMod ell) →+
      (ZMod ell × ZMod ell))
      (coordinateLineEquiv (F := ZMod ell) s).1 =
        (coordinateLineEquiv (F := ZMod ell)
          (powerImage
            (e (1,0)).1 (e (0,1)).1
            (e (1,0)).2 (e (0,1)).2 1 s)).1 := by
  have sameHom : (e : (ZMod ell × ZMod ell) →+
      (ZMod ell × ZMod ell)) =
        matrixPairHom
          (e (1,0)).1 (e (0,1)).1
          (e (1,0)).2 (e (0,1)).2 := by
    apply AddMonoidHom.ext
    intro v
    exact addEquiv_pair_matrix ell e v
  rw [sameHom]
  exact canonical_line_matrix_action ell _ _ _ _
    (addEquiv_pair_matrix_det_nonzero ell e) s

end Cryptopals.SEAPrimeProjectiveMatrixAction
