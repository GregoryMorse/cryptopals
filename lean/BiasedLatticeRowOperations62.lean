import BiasedSourceLattice62
import IntegerLatticeRowOperations

set_option autoImplicit false

/-! The explicit signed-source rows form the generic integer row lattice.
Every valid finite row-operation trace therefore preserves the signed witness.
This theorem concerns lattice membership, independently of LLL row selection. -/
namespace Cryptopals.BiasedLatticeRowOperations62

open BiasedSourceLattice62 (Vector diagonal slope offset)

def basis {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    Fin n ⊕ Fin 2 → Vector n
  | .inl row => diagonal scale q row
  | .inr row => if row = 0 then slope scale t else offset scale q u

theorem range_basis {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    Set.range (basis scale q t u) =
      Set.range (diagonal scale q) ∪ {slope scale t, offset scale q u} := by
  ext vector
  constructor
  · rintro ⟨row, rfl⟩
    cases row with
    | inl i => exact Or.inl ⟨i, rfl⟩
    | inr i =>
      by_cases first : i = 0
      · exact Or.inr (by simp [basis, first])
      · exact Or.inr (by simp [basis, first])
  · intro member
    rcases member with ⟨i, rfl⟩ | sentinel
    · exact ⟨.inl i, rfl⟩
    · rcases sentinel with rfl | rfl
      · exact ⟨.inr 0, by simp [basis]⟩
      · exact ⟨.inr 1, by simp [basis]⟩

theorem basis_lattice {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    IntegerLatticeRowOperations.lattice (basis scale q t u) =
      BiasedSourceLattice62.lattice scale q t u := by
  simp only [IntegerLatticeRowOperations.lattice, BiasedSourceLattice62.lattice,
    range_basis]

theorem signed_vector_survives_replay {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q)
    (operations : List (IntegerLatticeRowOperations.Operation (Fin n ⊕ Fin 2)))
    (valid : ∀ operation ∈ operations, IntegerLatticeRowOperations.Valid operation) :
    (fun i => -(bias i * scale), -d, q) ∈
      IntegerLatticeRowOperations.lattice
        (IntegerLatticeRowOperations.replay (basis scale q t u) operations) := by
  rw [IntegerLatticeRowOperations.replay_preserves_lattice (basis scale q t u)
    operations valid, basis_lattice]
  exact BiasedSourceLattice62.signed_bias_vector_mem scale q d m t u bias equations

end Cryptopals.BiasedLatticeRowOperations62
