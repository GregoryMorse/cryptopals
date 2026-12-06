import ConcreteLll62PublicCheck

set_option autoImplicit false
set_option Elab.async false

/-! The actual published twenty-signature mathematical input is fixed.
Its integer embedding, total LLL execution, row-one exposure and public
key checked extraction succeed together, with an empty failure event.
This does not assert a fresh-data LLL exposure law. -/
namespace Cryptopals.ConcreteChallenge62WholeMath

open Cryptopals.ConcreteBiasedECDSA62
def FixedResult : Prop :=
  (∀ index : Fin 20,
    d * t index = u index + bias index + m index * q) ∧
  ConcreteLll62Extractor.firstVerified q
    ConcreteLll62Extractor.officialRows
    ConcreteLll62PublicCheck.publicCheck = some d

theorem fixed_result : FixedResult := by
  exact ⟨twenty_integer_equations,
    ConcreteLll62PublicCheck.official_extractor_recovers⟩

noncomputable def FixedBad : Finset Unit := by
  classical
  exact Finset.univ.filter fun _ => ¬FixedResult

theorem fixed_bad_empty : FixedBad = ∅ := by
  classical
  simp [FixedBad, fixed_result]

theorem fixed_failure_zero :
    ((FixedBad.card : Rat) / (Fintype.card Unit : Rat)) = 0 := by
  simp [fixed_bad_empty]

end Cryptopals.ConcreteChallenge62WholeMath
