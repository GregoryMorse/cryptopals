import SEAProgramWork

set_option autoImplicit false
set_option Elab.async false

/-! Primitive value/None agreement composes through the actual register
interpreter even when host prices and retained caches differ. Intrinsic
state carriers supply their already proved cache invariants. -/
namespace Cryptopals.SEAProgramValueAgreement

open SEAProgramWork

structure Agreement {T S U : Type} (left : Arithmetic T S) (right : Arithmetic T U) : Prop where
  constant : ∀ n ls rs,(left.constant n ls).value=(right.constant n rs).value
  unary : ∀ operation value ls rs,(left.unary operation value ls).value=(right.unary operation value rs).value
  binary : ∀ operation x y ls rs,(left.binary operation x y ls).value=(right.binary operation x y rs).value

theorem instruction_agreement {T S U : Type} (left : Arithmetic T S) (right : Arithmetic T U)
    (same : Agreement left right) (env : Environment T) (step : Instruction) (ls : S) (rs : U) :
    (instruction left env step ls).value=(instruction right env step rs).value := by
  cases step with
  | constant n => exact same.constant n ls rs
  | unary operation index => exact same.unary operation (env index) ls rs
  | binary operation x y => exact same.binary operation (env x) (env y) ls rs

theorem run_agreement {T S U : Type} (left : Arithmetic T S) (right : Arithmetic T U)
    (same : Agreement left right) (code : List Instruction) (next : Nat) (env : Environment T) (ls : S) (rs : U) :
    (run left code next env ls).value=(run right code next env rs).value := by
  induction code generalizing next env ls rs with
  | nil => rfl
  | cons step rest ih =>
      have first := instruction_agreement left right same env step ls rs
      rw [run,run]
      unfold SEAStateResult.bind
      dsimp only
      rw [first]
      cases found : (instruction right env step rs).value with
      | none => rfl
      | some value => exact ih (next+1) (Function.update env next value) _ _

theorem finish_agreement {T S U : Type} (left : Arithmetic T S) (right : Arithmetic T U)
    (same : Agreement left right) (code : List Instruction) (next : Nat) (env : Environment T) (outputs : List Nat)
    (ls : S) (rs : U) :
    (finish left code next env outputs ls).value=(finish right code next env outputs rs).value := by
  unfold finish SEAStateResult.bind
  dsimp only
  rw [run_agreement left right same]
  cases found : (run right code next env rs).value <;> rfl

end Cryptopals.SEAProgramValueAgreement
