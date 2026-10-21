import Mathlib.Algebra.GroupWithZero.Units.Basic

/-! The memoized unit checks in the Python and C# Schoof torsion components.
    A cache hit is justified only by a previously validated inverse in the
    same component. Splitting creates a fresh empty cache because the
    quotient modulus, and hence the meaning of its elements, changes. -/
namespace Cryptopals.SchoofUnitCache

/-- Proof-carrying abstraction of one component's successful unit checks. -/
structure CertifiedUnitCache (R : Type*) [CommMonoidWithZero R] where
  entries : List R
  valid : ∀ value ∈ entries, IsUnit value

def empty (R : Type*) [CommMonoidWithZero R] : CertifiedUnitCache R :=
  ⟨[], by simp⟩

/-- A prior positive check is safe to reuse without rerunning Euclid. -/
theorem hit_isUnit {R : Type*} [CommMonoidWithZero R]
    (cache : CertifiedUnitCache R) (value : R)
    (hit : value ∈ cache.entries) : IsUnit value :=
  cache.valid value hit

/-- The unit cache may grow only after a checked inverse is available. -/
def insertCertified {R : Type*} [CommMonoidWithZero R]
    (cache : CertifiedUnitCache R) (value : R)
    (certified : IsUnit value) : CertifiedUnitCache R where
  entries := value :: cache.entries
  valid := by
    intro candidate member
    rcases List.mem_cons.mp member with rfl | old
    · exact certified
    · exact cache.valid candidate old

/-- A successful multiplication certificate justifies the cache insertion
    even when the quotient ring has zero divisors. -/
theorem unit_of_inverse {R : Type*} [CommMonoidWithZero R]
    (value inverse : R)
    (certificate : value * inverse = 1) :
    IsUnit value := by
  apply isUnit_iff_exists.mpr
  exact ⟨inverse, certificate, by simpa [mul_comm] using certificate⟩

def insertFromInverse {R : Type*} [CommMonoidWithZero R]
    (cache : CertifiedUnitCache R) (value inverse : R)
    (certificate : value * inverse = 1) : CertifiedUnitCache R :=
  insertCertified cache value (unit_of_inverse value inverse certificate)

theorem inserted_isUnit {R : Type*} [CommMonoidWithZero R]
    (cache : CertifiedUnitCache R) (value inverse : R)
    (certificate : value * inverse = 1) :
    IsUnit value := by
  exact hit_isUnit (insertFromInverse cache value inverse certificate)
    value (by simp [insertFromInverse, insertCertified])

/-- In a nontrivial quotient ring, a cached unit cannot be mistaken for
    the zero branch of a projective point comparison. -/
theorem hit_ne_zero {R : Type*} [CommMonoidWithZero R] [Nontrivial R]
    (cache : CertifiedUnitCache R) (value : R)
    (hit : value ∈ cache.entries) : value ≠ 0 :=
  (hit_isUnit cache value hit).ne_zero

end Cryptopals.SchoofUnitCache
