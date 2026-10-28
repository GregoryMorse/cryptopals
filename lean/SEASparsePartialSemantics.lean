import SEASparsePartialWork
import SEAElkiesPartialSemantics

set_option autoImplicit false

/-! The whole stateful partial is the iterated formal derivative over
any commutative ring. This includes nonreduced polynomial quotients and
dual numbers. Coefficients zero in the target ring still pay source work. -/
namespace Cryptopals.SEASparsePartialSemantics

open SEAStateResult SEASparsePartialCore SEAElkiesPartialStream

variable {T S : Type} {R : Type*} [CommRing R]

structure Meaning (ops : Arithmetic T S) (valid : T → Prop) (invariant : S → Prop)
    (decode : T → R) (constantBits exponentBits : Nat) : Prop where
  constant : ∀ (n : Int), n.natAbs.size ≤ constantBits →
    Ensures (fun value => valid value ∧ decode value=(n : R)) invariant (ops.constant n)
  add : ∀ a b, valid a → valid b →
    Ensures (fun value => valid value ∧ decode value=decode a+decode b) invariant (ops.add a b)
  mul : ∀ a b, valid a → valid b →
    Ensures (fun value => valid value ∧ decode value=decode a*decode b) invariant (ops.mul a b)
  power : ∀ a n, valid a → n.size ≤ exponentBits →
    Ensures (fun value => valid value ∧ decode value=decode a^n) invariant (ops.power a n)

theorem map_meaning {R' : Type*} [CommRing R'] (ops : Arithmetic T S)
    (valid : T → Prop) (invariant : S → Prop) (decode : T → R)
    (constantBits exponentBits : Nat) (correct : Meaning ops valid invariant decode constantBits exponentBits)
    (hom : R →+* R') : Meaning ops valid invariant (fun value => hom (decode value)) constantBits exponentBits where
  constant := by
    intro n cap state hs
    have before := correct.constant n cap state hs
    refine ⟨before.1,?_⟩
    intro answer returned
    have value := before.2 answer returned
    exact ⟨value.1,by rw [value.2,map_intCast]⟩
  add := by
    intro a b ha hb state hs
    have before := correct.add a b ha hb state hs
    refine ⟨before.1,?_⟩
    intro answer returned
    have value := before.2 answer returned
    exact ⟨value.1,by rw [value.2,map_add]⟩
  mul := by
    intro a b ha hb state hs
    have before := correct.mul a b ha hb state hs
    refine ⟨before.1,?_⟩
    intro answer returned
    have value := before.2 answer returned
    exact ⟨value.1,by rw [value.2,map_mul]⟩
  power := by
    intro a n ha cap state hs
    have before := correct.power a n ha cap state hs
    refine ⟨before.1,?_⟩
    intro answer returned
    have value := before.2 answer returned
    exact ⟨value.1,by rw [value.2,map_pow]⟩

theorem weighted_meaning (ops : Arithmetic T S) (valid : T → Prop) (invariant : S → Prop)
    (decode : T → R) (constantBits exponentBits : Nat)
    (correct : Meaning ops valid invariant decode constantBits exponentBits)
    (x y : T) (hx : valid x) (hy : valid y) (nx ny : Nat) (coefficient : Int)
    (cb : coefficient.natAbs.size ≤ constantBits) (xb : nx.size ≤ exponentBits) (yb : ny.size ≤ exponentBits) :
    Ensures (fun value => valid value ∧ decode value=(coefficient : R)*decode x^nx*decode y^ny)
      invariant (weighted ops x y nx ny coefficient) := by
  unfold weighted
  refine bind_ensures _ _ invariant _ _ (correct.power x nx hx xb) ?_
  intro px hp
  refine bind_ensures _ _ invariant _ _ (correct.power y ny hy yb) ?_
  intro py hq
  refine bind_ensures _ _ invariant _ _ (correct.mul px py hp.1 hq.1) ?_
  intro product ht
  refine bind_ensures _ _ invariant _ _ (correct.constant coefficient cb) ?_
  intro scalar hc
  refine bind_ensures _ _ invariant _ _ (correct.mul scalar product hc.1 ht.1) ?_
  intro answer ha
  apply (pure_bounded _ invariant answer _).2
  exact ⟨ha.1,by rw [ha.2,hc.2,ht.2,hp.2,hq.2]; ring⟩

theorem term_meaning (ops : Arithmetic T S) (valid : T → Prop) (invariant : S → Prop)
    (decode : T → R) (rows columns coefficientBits dx dy : Nat)
    (correct : Meaning ops valid invariant decode (coefficientHeight coefficientBits rows columns dx dy)
      (SEASparsePartialCore.exponentBits rows columns))
    (x y : T) (hx : valid x) (hy : valid y) (cell : Cell)
    (bounded : cell.i ≤ rows ∧ cell.j ≤ columns ∧ cell.coefficient.natAbs.size ≤ coefficientBits)
    (selected : Selected (selector dx dy) cell) :
    Ensures (fun value => valid value ∧ decode value=
      (SEAElkiesMonomialScale.value cell.coefficient cell.i cell.j dx dy : R)*
        decode x^(cell.i-dx)*decode y^(cell.j-dy)) invariant (term ops x y dx dy cell) := by
  have caps := selected_caps cell rows columns coefficientBits dx dy bounded selected
  have body := weighted_meaning ops valid invariant decode _ _ correct x y hx hy (cell.i-dx) (cell.j-dy)
    (SEAElkiesMonomialScale.compute cell.coefficient cell.i cell.j dx dy).value caps.1 caps.2.1 caps.2.2
  simpa only [SEASparsePartialCore.term,pad,Ensures,SEAElkiesMonomialScale.value_erasure] using body

theorem run_meaning (ops : Arithmetic T S) (valid : T → Prop) (invariant : S → Prop)
    (decode : T → R) (rows columns coefficientBits dx dy : Nat)
    (correct : Meaning ops valid invariant decode (coefficientHeight coefficientBits rows columns dx dy)
      (SEASparsePartialCore.exponentBits rows columns))
    (x y : T) (hx : valid x) (hy : valid y) (cells : List Cell)
    (bounded : SEAElkiesPartialStream.Bounded cells ⟨rows,columns,coefficientBits,0,0⟩)
    (incoming : T) (good : valid incoming) :
    Ensures (fun value => valid value ∧ decode value=decode incoming+
      SEAElkiesPartialSemantics.sumMeaning (Int.castRingHom R) (selector dx dy) (decode x) (decode y) cells)
      invariant (SEASparsePartialWork.run ops x y dx dy cells incoming) := by
  induction cells generalizing incoming with
  | nil =>
      exact (pure_bounded _ invariant incoming ⟨good,by simp only [SEAElkiesPartialSemantics.sumMeaning,add_zero]⟩).2
  | cons cell rest ih =>
      have head := bounded cell List.mem_cons_self
      have tail : SEAElkiesPartialStream.Bounded rest ⟨rows,columns,coefficientBits,0,0⟩ :=
        fun c member => bounded c (List.mem_cons_of_mem cell member)
      by_cases selected : Selected (selector dx dy) cell
      · rw [SEASparsePartialWork.run,ite_eq_left selected]
        refine bind_ensures _ _ invariant _ _
          (term_meaning ops valid invariant decode rows columns coefficientBits dx dy correct x y hx hy cell head selected) ?_
        intro monomial hm
        refine bind_ensures _ _ invariant _ _ (correct.add incoming monomial good hm.1) ?_
        intro next hn
        have later := ih tail next hn.1
        intro state hs
        refine ⟨(later state hs).1,?_⟩
        intro answer returned
        have result := (later state hs).2 answer returned
        refine ⟨result.1,?_⟩
        rw [result.2,hn.2,hm.2,SEAElkiesPartialSemantics.sumMeaning,ite_eq_left selected]
        simp only [Int.coe_castRingHom,selector]
        ring
      · simpa only [SEASparsePartialWork.run,SEAElkiesPartialSemantics.sumMeaning,ite_eq_right selected]
          using ih tail incoming good

theorem complete_derivative (ops : Arithmetic T S) (valid : T → Prop) (invariant : S → Prop)
    (decode : T → R) (columns coefficientBits dx dy : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns coefficientBits)
    (correct : Meaning ops valid invariant decode (coefficientHeight coefficientBits input.length columns dx dy)
      (SEASparsePartialCore.exponentBits input.length columns))
    (csharp : Bool) (x y : T) (hx : valid x) (hy : valid y) :
    Ensures (fun value => valid value ∧ decode value=
      SEAEtaSparsePartials59.evalAt
        (SEAElkiesPartialSemantics.mixed dx dy
          (SEAElkiesPartialSemantics.polynomial (Int.castRingHom R) (SEAElkiesPartialLayout.cells 0 input)))
        (decode x) (decode y)) invariant (SEASparsePartialWork.compute ops csharp x y dx dy input) := by
  change Ensures _ invariant (bind (ops.constant 0) fun initial =>
    SEASparsePartialWork.run ops x y dx dy (SEAElkiesPartialLayout.cells 0 input) initial)
  refine bind_ensures _ _ invariant _ _ (correct.constant 0 (by simp)) ?_
  intro initial hi
  have body := run_meaning ops valid invariant decode input.length columns coefficientBits dx dy
    correct x y hx hy _ (SEAElkiesPartialLayout.original_bounds input columns coefficientBits 0 0 bounded) initial hi.1
  intro state hs
  refine ⟨(body state hs).1,?_⟩
  intro answer returned
  have result := (body state hs).2 answer returned
  refine ⟨result.1,?_⟩
  rw [result.2,hi.2,Int.cast_zero,zero_add]
  exact (SEAElkiesPartialSemantics.polynomial_meaning (Int.castRingHom R) (selector dx dy)
    (decode x) (decode y) _).symm

end Cryptopals.SEASparsePartialSemantics
