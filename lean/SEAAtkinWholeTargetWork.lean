import SEAQuotientTargetWork
import SEAAtkinFrobeniusSeedWork

set_option autoImplicit false
set_option Elab.async false

/-! The two actual raw constant embeddings precede the shared-register
generic target. They and the target thread the freshly constructed
reciprocal cache. The complete bound includes every failed division and
uses the original constant/row/degree envelopes, never a successful run. -/
namespace Cryptopals.SEAAtkinWholeTargetWork

open SchoofCanonicalCoefficients SchoofModularProductWork SEAStateResult

abbrev Input := SEAAtkinFrobeniusSeedWork.Input
abbrev Value (p degree : Nat) := {value : List Int // SEAQuotientTargetWork.Valid p degree value}
abbrev State (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) :=
  {state : Cache // SEAQuotientTargetWork.Invariant p initial state}

theorem x_safe (p degree : Nat) [Fact (Nat.Prime p)] (large : 2≤degree) :
    SEAQuotientTargetWork.Valid p degree [0,1] := by
  have canonical : Canonical p [0] := by
    intro value member
    have same : value=0 := List.mem_singleton.mp member
    rw [same]
    exact ⟨by decide,by exact_mod_cast (Fact.out : Nat.Prime p).pos⟩
  have normalized := SchoofModulusConstructionWork.monic_array_normalized p (Fact.out : Nat.Prime p).one_lt [0] canonical
  exact ⟨normalized,by simpa only [List.length_cons,List.length_nil] using large⟩

def x (p : Nat) [Fact (Nat.Prime p)] (input : Input p) : Value p input.initial.length :=
  ⟨[0,1],x_safe p input.initial.length input.large⟩

noncomputable def arithmetic (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits) :=
  SEAQuotientTargetWork.arithmetic host p p.size (Nat.lt_size_self p) input.initial input.canonical
    (by have large := input.large; omega) bits columns rows bounded

noncomputable def run (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (ell s : Nat) (rawA rawB : Int) : Action (List (Value p input.initial.length)) (State p input.initial) :=
  let ops := arithmetic host p input bits columns rows bounded
  bind (ops.constant rawA) fun a => bind (ops.constant rawB) fun b =>
    SEAGenericTargetProgram.compute ops ell s a b (x p input)

def constantBudget (host : Bool) (p degree inputBits : Nat) : Nat :=
  SEAQuotientConstantWork.budget host p.size inputBits degree degree

def bodyBudget (host : Bool) (p degree bits columns count ell s inputBits : Nat) : Nat :=
  2*constantBudget host p degree inputBits+
    SEAGenericTargetProgram.budget (SEAQuotientTargetWork.prices host p.size degree bits count columns) ell s+2

attribute [local irreducible] SEAGenericTargetProgram.compute SEAGenericTargetProgram.budget
  SEAQuotientConstantWork.step SEAQuotientConstantWork.budget

theorem constant_bounded (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (inputBits : Nat) (value : Int) (within : value.natAbs.size ≤ inputBits) :
    Bounded (fun _ => True) (fun _ => True) (constantBudget host p input.initial.length inputBits)
      ((arithmetic host p input bits columns rows bounded).constant value) := by
  have safe := SEAProgramDomain.sealed_bounded _ _ _ _
    (SEAQuotientTargetWork.raw_bounded host p p.size (Nat.lt_size_self p) input.initial input.canonical
      (by have large := input.large; omega) bits columns rows bounded)
  refine ⟨?_,(safe.constant value).2⟩
  intro state _
  change (SEAQuotientConstantWork.step host p input.initial value state.val).cost≤_
  exact SEAQuotientConstantWork.complete_cost host p p.size inputBits input.initial.length (Nat.lt_size_self p)
    input.initial value state.val input.canonical (Nat.le_refl _) (by have large := input.large; omega) within state.property.1

theorem run_bounded (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (ell s inputBits : Nat) (rawA rawB : Int)
    (ha : rawA.natAbs.size ≤ inputBits) (hb : rawB.natAbs.size ≤ inputBits) :
    Bounded (fun _ => True) (fun _ => True)
      (bodyBudget host p input.initial.length bits columns rows.length ell s inputBits)
      (run host p input bits columns rows bounded ell s rawA rawB) := by
  have first := constant_bounded host p input bits columns rows bounded inputBits rawA ha
  have second := constant_bounded host p input bits columns rows bounded inputBits rawB hb
  have target := SEAQuotientTargetWork.complete_bounded host p p.size (Nat.lt_size_self p)
    input.initial input.canonical (by have large := input.large; omega) bits columns rows bounded ell s
  have combined := bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _ _ _ first (by
    intro a _
    exact bind_bounded (fun _ => True) (fun _ => True) (fun _ => True) _ _ _ _ second (fun b _ => target a b (x p input)))
  convert combined using 1
  · unfold bodyBudget
    omega
  · rfl

noncomputable def initialState (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p) : State p input.initial :=
  ⟨(SEAQuotientConstructionWork.execute host p input.initial).cache,
    SEAQuotientArithmeticWork.initialized_cache host p input.initial (by have large := input.large; omega)⟩

theorem complete_cost (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (bits columns : Nat) (rows : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded rows columns bits)
    (ell s inputBits : Nat) (rawA rawB : Int)
    (ha : rawA.natAbs.size ≤ inputBits) (hb : rawB.natAbs.size ≤ inputBits) :
    (SEAQuotientConstructionWork.execute host p input.initial).cost+
      (run host p input bits columns rows bounded ell s rawA rawB (initialState host p input)).cost≤
    SEAQuotientConstructionWork.budget p.size input.initial.length+
      bodyBudget host p input.initial.length bits columns rows.length ell s inputBits :=
  Nat.add_le_add (SEAQuotientConstructionWork.complete_cost host p p.size (Nat.lt_size_self p) input.initial input.canonical)
    ((run_bounded host p input bits columns rows bounded ell s inputBits rawA rawB ha hb).1 _ True.intro)

end Cryptopals.SEAAtkinWholeTargetWork
