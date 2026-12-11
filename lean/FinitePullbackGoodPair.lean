import FiniteFreeTailGoodMass

set_option autoImplicit false
set_option Elab.async false

/-! Project a good table/world pair from a pullback product cell without
opening the concrete source-coordinate equivalence. -/
namespace Cryptopals.FinitePullbackGoodPair

open Cryptopals.FiniteFreeTailGoodMass

theorem pullback_good_pair
    {Source Old Tail Table World : Type*} [Fintype Tail]
    (split : Source ≃ ((Old × Tail) × (Table × World)))
    (old : Old) (good : Finset (Table × World)) (source : Source)
    (member : source ∈ pullbackCell split
      (goodCell (Tail := Tail) old good)) :
    (split source).2 ∈ good := by
  classical
  have coordinate := (mem_pullback_cell split _ source).mp member
  change split source ∈
    (({old} : Finset Old).product (Finset.univ : Finset Tail)).product
      good at coordinate
  exact (Finset.mem_product.mp coordinate).2

end Cryptopals.FinitePullbackGoodPair
