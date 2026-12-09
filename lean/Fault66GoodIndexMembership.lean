import Fault66IndexedSourceHazard

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option linter.constructorNameAsVariable false

/-! Every member used to construct the finite success image is a stopping
choice. This isolates the generic image argument from the curve source law. -/
namespace Cryptopals.Fault66GoodIndexMembership

open Cryptopals.Fault66IndexedSourceHazard

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order

theorem included_good_stops
    (known fullBits : List Bool) (targeted : Bool)
    (bad : Finset (Fin (order - 1)))
    (good : FreshGoodChoice known fullBits targeted bad) :
    continues known fullBits targeted bad
      ((Fintype.equivFin (FullChoice known fullBits targeted))
        (includeGood known fullBits targeted bad good)) = false := by
  classical
  let encode : FreshGoodChoice known fullBits targeted bad →
      Fin (Fintype.card (FullChoice known fullBits targeted)) :=
    fun choice => (Fintype.equivFin (FullChoice known fullBits targeted))
      (includeGood known fullBits targeted bad choice)
  have member : encode good ∈ goodIndices known fullBits targeted bad := by
    change encode good ∈ Finset.univ.image encode
    simp only [Finset.mem_image, Finset.mem_univ, true_and]
    exact ⟨good, rfl⟩
  change decide (encode good ∉ goodIndices known fullBits targeted bad) = false
  simp [member]

end Cryptopals.Fault66GoodIndexMembership
