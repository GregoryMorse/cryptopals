import SchoofProjective

/-! Specialization of the host Jacobian formulas from a torsion quotient to a field. -/
namespace Cryptopals.SchoofSpecialization

open Cryptopals.SchoofProjective

variable {R S : Type*} [CommRing R] [CommRing S]
  [DecidableEq R] [DecidableEq S]

omit [DecidableEq R] [DecidableEq S] in
theorem map_infinity (hom : R →+* S) :
    mapPoint hom (infinity : Point R) = infinity := by
  simp [mapPoint, infinity]

omit [DecidableEq R] [DecidableEq S] in
theorem map_double (hom : R →+* S) (a : R) (point : Point R) :
    mapPoint hom (double a point) =
      double (hom a) (mapPoint hom point) := by
  cases point
  apply Point.ext <;> simp [mapPoint, double, map_ofNat]

omit [DecidableEq R] [DecidableEq S] in
theorem map_crossX (hom : R →+* S) (left right : Point R) :
    hom (crossX left right) =
      crossX (mapPoint hom left) (mapPoint hom right) := by
  simp [crossX, mapPoint]

omit [DecidableEq R] [DecidableEq S] in
theorem map_crossY (hom : R →+* S) (left right : Point R) :
    hom (crossY left right) =
      crossY (mapPoint hom left) (mapPoint hom right) := by
  simp [crossY, mapPoint]

omit [DecidableEq R] [DecidableEq S] in
theorem map_addDistinct (hom : R →+* S) (left right : Point R) :
    mapPoint hom (addDistinct left right) =
      addDistinct (mapPoint hom left) (mapPoint hom right) := by
  cases left
  cases right
  apply Point.ext <;>
    simp [mapPoint, addDistinct, crossX, crossY, map_ofNat]

/-- A quotient branch specializes faithfully when neither tested zero changes. -/
theorem map_doubleHost (hom : R →+* S) (a : R) (point : Point R)
    (zStable : hom point.z = 0 ↔ point.z = 0)
    (yStable : hom point.y = 0 ↔ point.y = 0) :
    mapPoint hom (doubleHost a point) =
      doubleHost (hom a) (mapPoint hom point) := by
  by_cases branch : point.z = 0 ∨ point.y = 0
  · have mappedBranch : (mapPoint hom point).z = 0 ∨
        (mapPoint hom point).y = 0 := by
      simpa only [mapPoint] using
        branch.elim (fun h => Or.inl (zStable.mpr h))
          (fun h => Or.inr (yStable.mpr h))
    simp [doubleHost, branch, mappedBranch, map_infinity]
  · have mappedBranch : ¬((mapPoint hom point).z = 0 ∨
        (mapPoint hom point).y = 0) := by
      intro h
      exact branch (h.elim
        (fun hz => Or.inl (zStable.mp (by simpa [mapPoint] using hz)))
        (fun hy => Or.inr (yStable.mp (by simpa [mapPoint] using hy))))
    simp [doubleHost, branch, mappedBranch, map_double]

/-- Each tested zero must retain its truth value at this specialization. -/
theorem map_addHost (hom : R →+* S) (a : R) (left right : Point R)
    (leftZ : hom left.z = 0 ↔ left.z = 0)
    (rightZ : hom right.z = 0 ↔ right.z = 0)
    (leftY : hom left.y = 0 ↔ left.y = 0)
    (hStable : hom (crossX left right) = 0 ↔ crossX left right = 0)
    (rStable : hom (crossY left right) = 0 ↔ crossY left right = 0) :
    mapPoint hom (addHost a left right) =
      addHost (hom a) (mapPoint hom left) (mapPoint hom right) := by
  have mappedH : crossX (mapPoint hom left) (mapPoint hom right) = 0 ↔
      crossX left right = 0 := by
    rw [← map_crossX]
    exact hStable
  have mappedR : crossY (mapPoint hom left) (mapPoint hom right) = 0 ↔
      crossY left right = 0 := by
    rw [← map_crossY]
    exact rStable
  by_cases lz : left.z = 0
  · have mlz : (mapPoint hom left).z = 0 := leftZ.mpr lz
    simp [addHost, lz, mlz]
  · have mlz : (mapPoint hom left).z ≠ 0 := by
      intro zero
      exact lz (leftZ.mp zero)
    by_cases rz : right.z = 0
    · have mrz : (mapPoint hom right).z = 0 := rightZ.mpr rz
      simp [addHost, lz, rz, mlz, mrz]
    · have mrz : (mapPoint hom right).z ≠ 0 := by
        intro zero
        exact rz (rightZ.mp zero)
      by_cases h : crossX left right = 0
      · have mh : crossX (mapPoint hom left) (mapPoint hom right) = 0 :=
          mappedH.mpr h
        by_cases r : crossY left right = 0
        · have mr : crossY (mapPoint hom left) (mapPoint hom right) = 0 :=
            mappedR.mpr r
          simp [addHost, lz, rz, h, r, mlz, mrz, mh, mr,
            map_doubleHost hom a left leftZ leftY]
        · have mr : crossY (mapPoint hom left) (mapPoint hom right) ≠ 0 := by
            intro zero
            exact r (mappedR.mp zero)
          simp [addHost, lz, rz, h, r, mlz, mrz, mh, mr, map_infinity]
      · have mh : crossX (mapPoint hom left) (mapPoint hom right) ≠ 0 := by
          intro zero
          exact h (mappedH.mp zero)
        simp [addHost, lz, rz, h, mlz, mrz, mh, map_addDistinct]

section NontrivialTarget

variable [Nontrivial R] [Nontrivial S]

omit [DecidableEq R] [DecidableEq S] in
/-- A zero-or-unit certificate makes a branch test stable at every field root. -/
theorem zero_stable_of_zero_or_unit (hom : R →+* S) (value : R)
    (cert : value = 0 ∨ IsUnit value) :
    hom value = 0 ↔ value = 0 := by
  rcases cert with zero | unit
  · simp [zero]
  · have mappedUnit : IsUnit (hom value) := unit.map hom
    exact ⟨fun mappedZero => False.elim (mappedUnit.ne_zero mappedZero),
      fun zero => False.elim (unit.ne_zero zero)⟩

/-- Unit certificates discharge all five branch conditions of addition. -/
theorem map_addHost_of_zero_or_unit (hom : R →+* S) (a : R)
    (left right : Point R)
    (leftZ : left.z = 0 ∨ IsUnit left.z)
    (rightZ : right.z = 0 ∨ IsUnit right.z)
    (leftY : left.y = 0 ∨ IsUnit left.y)
    (crossXCert : crossX left right = 0 ∨ IsUnit (crossX left right))
    (crossYCert : crossY left right = 0 ∨ IsUnit (crossY left right)) :
    mapPoint hom (addHost a left right) =
      addHost (hom a) (mapPoint hom left) (mapPoint hom right) := by
  exact map_addHost hom a left right
    (zero_stable_of_zero_or_unit hom left.z leftZ)
    (zero_stable_of_zero_or_unit hom right.z rightZ)
    (zero_stable_of_zero_or_unit hom left.y leftY)
    (zero_stable_of_zero_or_unit hom (crossX left right) crossXCert)
    (zero_stable_of_zero_or_unit hom (crossY left right) crossYCert)

end NontrivialTarget

end Cryptopals.SchoofSpecialization
