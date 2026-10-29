import SEAProgramSeal
import SEAProgramSemantics

set_option autoImplicit false

/-! Domain proofs are attached to carriers, not dynamically rechecked after
each instruction. Thus canonical output and retained-cache lemmas compose
with the literal shared-register interpreter without adding arithmetic. -/
namespace Cryptopals.SEAProgramDomain

open SEAStateResult SEAProgramWork

structure Arithmetic (T S : Type) (valid : T → Prop) where
  constant : Int → Action T S
  unary : Unary → {value : T // valid value} → Action T S
  binary : Binary → {value : T // valid value} → {value : T // valid value} → Action T S

structure Safe {T S : Type} {valid : T → Prop} (invariant : S → Prop)
    (ops : Arithmetic T S valid) (prices : Prices) : Prop where
  constant : ∀ n, Bounded valid invariant (prices.constant n) (ops.constant n)
  unary : ∀ operation value, Bounded valid invariant (prices.unary operation) (ops.unary operation value)
  binary : ∀ operation left right,
    Bounded valid invariant (prices.binary operation) (ops.binary operation left right)

def constrained {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (ops : Arithmetic T S valid) (prices : Prices) (safe : Safe invariant ops prices) :
    SEAProgramWork.Arithmetic {value : T // valid value} {state : S // invariant state} where
  constant := fun n => SEAProgramSeal.constrain valid invariant _ (ops.constant n) (safe.constant n)
  unary := fun operation value => SEAProgramSeal.constrain valid invariant _ (ops.unary operation value) (safe.unary operation value)
  binary := fun operation left right => SEAProgramSeal.constrain valid invariant _ (ops.binary operation left right) (safe.binary operation left right)

theorem sealed_bounded {T S : Type} (valid : T → Prop) (invariant : S → Prop)
    (ops : Arithmetic T S valid) (prices : Prices) (safe : Safe invariant ops prices) :
    SEAProgramWork.Safe (constrained valid invariant ops prices safe) prices where
  constant := fun n => SEAProgramSeal.bounded _ _ _ _ (safe.constant n)
  unary := fun operation value => SEAProgramSeal.bounded _ _ _ _ (safe.unary operation value)
  binary := fun operation left right => SEAProgramSeal.bounded _ _ _ _ (safe.binary operation left right)

structure Meaning {T S D : Type} {valid : T → Prop} (invariant : S → Prop) (ops : Arithmetic T S valid)
    (pureOps : SEAProgramSemantics.Arithmetic D) (decode : T → D) : Prop where
  constant : ∀ n state, invariant state → ∀ value, (ops.constant n state).value=some value → decode value=pureOps.constant n
  unary : ∀ operation x state, invariant state → ∀ value, (ops.unary operation x state).value=some value →
    decode value=pureOps.unary operation (decode x.val)
  binary : ∀ operation x y state, invariant state → ∀ value, (ops.binary operation x y state).value=some value →
    decode value=pureOps.binary operation (decode x.val) (decode y.val)

theorem sealed_meaning {T S D : Type} (valid : T → Prop) (invariant : S → Prop)
    (ops : Arithmetic T S valid) (prices : Prices) (safe : Safe invariant ops prices)
    (pureOps : SEAProgramSemantics.Arithmetic D) (decode : T → D) (meaning : Meaning invariant ops pureOps decode) :
    SEAProgramSemantics.Meaning (constrained valid invariant ops prices safe) pureOps (fun value => decode value.val) where
  constant := fun n state value returned => meaning.constant n state.val state.property value.val
    (SEAProgramSeal.returned_projection _ _ _ _ (safe.constant n) state value returned)
  unary := fun operation x state value returned => meaning.unary operation x state.val state.property value.val
    (SEAProgramSeal.returned_projection _ _ _ _ (safe.unary operation x) state value returned)
  binary := fun operation x y state value returned => meaning.binary operation x y state.val state.property value.val
    (SEAProgramSeal.returned_projection _ _ _ _ (safe.binary operation x y) state value returned)

end Cryptopals.SEAProgramDomain
