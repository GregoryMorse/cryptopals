import SEAQuotientProgramAgreement
import SEAAtkinWholeTargetWork

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1200000

/-! Compose literal quotient interpreter agreement with both actual raw
constant embeddings. Static proof envelopes do not alter execution. -/
namespace Cryptopals.SEAAtkinTargetAgreement

open SEAStateResult SEAAtkinWholeTargetWork

attribute [local irreducible] SEAAtkinWholeTargetWork.arithmetic SEAQuotientTargetWork.arithmetic
  SEAQuotientTargetWork.prices SEAQuotientArithmeticWork.budget

theorem bind_agreement {T V S U : Type} (left : Action T S) (right : Action T U)
    (nextLeft : T → Action V S) (nextRight : T → Action V U) (ls : S) (rs : U)
    (same : (left ls).value=(right rs).value)
    (nextSame : ∀ value ls rs,(nextLeft value ls).value=(nextRight value rs).value) :
    (SEAStateResult.bind left nextLeft ls).value=(SEAStateResult.bind right nextRight rs).value := by
  unfold SEAStateResult.bind
  dsimp only
  rw [same]
  cases found : (right rs).value with
  | none => rfl
  | some value => exact nextSame value _ _

theorem constrain_irrelevance {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (leftPrice rightPrice : Nat) (action : Action T S)
    (leftSafe : Bounded valid invariant leftPrice action) (rightSafe : Bounded valid invariant rightPrice action) :
    SEAProgramSeal.constrain valid invariant leftPrice action leftSafe=
      SEAProgramSeal.constrain valid invariant rightPrice action rightSafe := by
  funext state
  unfold SEAProgramSeal.constrain
  rfl

theorem bounds_irrelevance (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (leftBits leftColumns rightBits rightColumns : Nat) (rows : List (List Int))
    (leftBounded : SEAElkiesPartialLayout.InputBounded rows leftColumns leftBits)
    (rightBounded : SEAElkiesPartialLayout.InputBounded rows rightColumns rightBits) :
    @Eq (SEAProgramWork.Arithmetic (Value p input.initial.length) (State p input.initial))
      (arithmetic host p input leftBits leftColumns rows leftBounded)
      (arithmetic host p input rightBits rightColumns rows rightBounded) := by
  unfold arithmetic SEAQuotientTargetWork.arithmetic SEAProgramDomain.constrained
  congr 1

theorem run_bounds_irrelevance (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (leftBits leftColumns rightBits rightColumns : Nat) (rows : List (List Int))
    (leftBounded : SEAElkiesPartialLayout.InputBounded rows leftColumns leftBits)
    (rightBounded : SEAElkiesPartialLayout.InputBounded rows rightColumns rightBits)
    (ell s : Nat) (rawA rawB : Int) :
    run host p input leftBits leftColumns rows leftBounded ell s rawA rawB=
      run host p input rightBits rightColumns rows rightBounded ell s rawA rawB := by
  unfold run
  rw [bounds_irrelevance host p input leftBits leftColumns rightBits rightColumns rows leftBounded rightBounded]

theorem run_agreement (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (ell s : Nat) (rawA rawB : Int) (ls rs : State p input.initial) :
    (run false p input bits columns rows bounded ell s rawA rawB ls).value=
      (run true p input bits columns rows bounded ell s rawA rawB rs).value := by
  have same := SEAQuotientProgramAgreement.arithmetic_agreement p p.size (Nat.lt_size_self p)
    input.initial input.canonical (by have large := input.large; omega) bits columns rows bounded
  unfold run arithmetic
  apply bind_agreement
  · exact same.constant rawA ls rs
  · intro a ls rs
    apply bind_agreement
    · exact same.constant rawB ls rs
    · intro b ls rs
      exact SEAQuotientProgramAgreement.target_agreement p p.size (Nat.lt_size_self p)
        input.initial input.canonical (by have large := input.large; omega) bits columns rows bounded
        ell s a b (x p input) ls rs

end Cryptopals.SEAAtkinTargetAgreement
