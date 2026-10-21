import SEAVeluSourceArrayHead

set_option autoImplicit false

/-! The source-shaped first-three Newton target and its polynomial head
commute with a ring homomorphism. -/
namespace Cryptopals.SEAVeluTargetMap

open Polynomial SEAVeluSourceArrayHead SEAVeluNewtonThree

def mapTarget {F E : Type*} [CommRing F] [CommRing E]
    (hom : RingHom F E) (target : Prod F (Prod F F)) : Prod E (Prod E E) :=
  (hom target.1, hom target.2.1, hom target.2.2)

def mapHead {F E : Type*} [CommRing F] [CommRing E]
    (hom : RingHom F E) (head : Head F) : Head E :=
  { first := hom head.first,
    second := hom head.second,
    third := hom head.third }

theorem target_from_head_map
    {F E : Type*} [CommRing F] [CommRing E]
    (hom : RingHom F E) (a b : F) (d : Nat) (head : Head F) :
    mapTarget hom (targetFromHead a b d head) =
      targetFromHead (hom a) (hom b) d (mapHead hom head) := by
  ext <;> simp [mapTarget, mapHead, targetFromHead, secondSum, thirdSum, map_ofNat]

theorem array_head_map
    {F E : Type*} [CommRing F] [CommRing E]
    (hom : RingHom F E) (coefficients : List F) (d : Nat) :
    mapHead hom (arrayHead coefficients d) =
      arrayHead (coefficients.map hom) d := by
  have getDmap (i : Nat) :
      hom (coefficients.getD i 0) =
        (coefficients.map hom).getD i 0 := by
    simpa only [map_zero] using
      (List.getD_map coefficients (0 : F) (n := i) hom).symm
  by_cases h1 : 1 <= d <;> by_cases h2 : 2 <= d <;>
    by_cases h3 : 3 <= d <;>
    simp only [mapHead, arrayHead, h1, h2, h3, ite_true, ite_false,
      map_zero, getDmap]

theorem source_array_target_map
    {F E : Type*} [CommRing F] [CommRing E]
    (hom : RingHom F E) (a b : F) (coefficients : List F) :
    mapTarget hom (sourceArrayTarget a b coefficients) =
      sourceArrayTarget (hom a) (hom b) (coefficients.map hom) := by
  rw [source_array_target_eq_newton]
  rw [source_array_target_eq_newton]
  simp only [List.length_map]
  rw [target_from_head_map, array_head_map]

theorem polynomial_head_map
    {F E : Type*} [CommRing F] [CommRing E]
    (hom : RingHom F E) (kernel : F[X]) (d : Nat) :
    mapHead hom
      (Head.mk
        (if 1 <= d then kernel.coeff (d - 1) else 0)
        (if 2 <= d then kernel.coeff (d - 2) else 0)
        (if 3 <= d then kernel.coeff (d - 3) else 0)) =
      Head.mk
        (if 1 <= d then (kernel.map hom).coeff (d - 1) else 0)
        (if 2 <= d then (kernel.map hom).coeff (d - 2) else 0)
        (if 3 <= d then (kernel.map hom).coeff (d - 3) else 0) := by
  by_cases h1 : 1 <= d <;> by_cases h2 : 2 <= d <;>
    by_cases h3 : 3 <= d <;>
    simp [mapHead, h1, h2, h3]

end Cryptopals.SEAVeluTargetMap
