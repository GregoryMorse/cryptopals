import SEARegularTargetWork

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! Compose the complete regular source schedule with the scalar and
dual-number interpretations. The signed finish uses the actual final
inverse scale. A successful result is a consequence of these literal
actions, rather than an assumed partial or derivative transcript. -/
namespace Cryptopals.SEARegularTargetSemantics

open SEAStateResult SEAProgramWork SEAProgramSemantics SEARegularTargetProgram
open scoped RightActions

theorem prepare_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S) (math : PureArithmetic D)
    (decode : T → D) (meaning : Meaning ops math decode) (ell s : Nat) (a b g : T)
    (state : S) (answer : Environment T)
    (returned : (run ops (prepareCode ell s) 3 (tripleInput a b g) state).value=some answer) :
    (prepared answer).map decode=prepare math s (decode a) (decode b) (decode g) := by
  rw [prepared_map,run_decodes ops math decode meaning _ _ _ _ state returned,triple_input_map,prepare_formula]

theorem fourth_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S) (math : PureArithmetic D)
    (decode : T → D) (meaning : Meaning ops math decode) (ell s : Nat) (g j : T)
    (state : S) (answer : T)
    (returned : (select ops (fourthCode ell s) 2 (pairInput g j) fourthOutput state).value=some answer) :
    decode answer=fourth math ell s (decode g) (decode j) := by
  have result := select_decodes ops math decode meaning _ _ _ _ state answer returned
  rw [pair_input_map] at result
  exact result.trans (fourth_formula math ell s (decode g) (decode j))

theorem finish_decodes {T S D : Type} (ops : SEAProgramWork.Arithmetic T S) (math : PureArithmetic D)
    (decode : T → D) (meaning : Meaning ops math decode) (ell s : Nat) (q j h four fourDot : T)
    (state : S) (answer : Environment T)
    (returned : (run ops (finishCode ell s) 5 (finishInput q j h four fourDot) state).value=some answer) :
    (target answer).map decode=finishFormula math ell (decode q) (decode j) (decode h) (decode four) (decode fourDot) := by
  rw [target_map,run_decodes ops math decode meaning _ _ _ _ state returned,finish_input_map,finish_formula]

noncomputable def formula (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) (ell s : Nat)
    (a b g : ZMod p) : Target (ZMod p) :=
  let ready := prepare (SEARegularScalarInstance.mathematical p input) s a b g
  let four := fourth (SEARegularJetInstance.mathematical p input) ell s ⟨g,ready.gDot⟩ ⟨ready.j,ready.jDot⟩
  finishFormula (SEARegularScalarInstance.mathematical p input) ell ready.q ready.j ready.h four.fst four.snd

theorem returned_formula (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (bits columns : Nat)
    (input : List (List Int)) (bounded : SEAElkiesPartialLayout.InputBounded input columns bits)
    (ell s : Nat) (a b g : Int) (state : SEARegularScalarInstance.State)
    (answer : Target (SEARegularScalarInstance.Scalar p))
    (returned : (SEARegularTargetWork.compute csharp p (Fact.out : Nat.Prime p).pos bits columns input bounded ell s a b g state).value=some answer) :
    answer.map (fun value => (value.val : ZMod p))=formula p input ell s (a : ZMod p) (b : ZMod p) (g : ZMod p) := by
  unfold SEARegularTargetWork.compute at returned
  dsimp only at returned
  obtain ⟨aa,ha,later⟩ := returned_bind _ _ state answer returned
  obtain ⟨bb,hb,later⟩ := returned_bind _ _ _ answer later
  obtain ⟨gg,hg,later⟩ := returned_bind _ _ _ answer later
  obtain ⟨before,hpre,later⟩ := returned_bind _ _ _ answer later
  obtain ⟨four,hfour,later⟩ := returned_bind _ _ _ answer later
  obtain ⟨after,hfinish,done⟩ := returned_bind _ _ _ answer later
  have equal : target after=answer := Option.some.inj done
  have aLaw := SEARegularScalarInstance.input_field csharp p (Fact.out : Nat.Prime p).pos a state aa ha
  have bLaw := SEARegularScalarInstance.input_field csharp p (Fact.out : Nat.Prime p).pos b _ bb hb
  have gLaw := SEARegularScalarInstance.input_field csharp p (Fact.out : Nat.Prime p).pos g _ gg hg
  have preLaw := prepare_decodes _ _ _ (SEARegularScalarInstance.meaning csharp p bits columns input bounded)
    ell s aa bb gg _ before hpre
  rw [aLaw,bLaw,gLaw] at preLaw
  have qLaw := congrArg Prepared.q preLaw
  have jLaw := congrArg Prepared.j preLaw
  have hLaw := congrArg Prepared.h preLaw
  have gdLaw := congrArg Prepared.gDot preLaw
  have jdLaw := congrArg Prepared.jDot preLaw
  have fourLaw := fourth_decodes _ _ _ (SEARegularJetInstance.meaning csharp p bits columns input bounded)
    ell s (SEARegularJetInstance.pair gg (prepared before).gDot)
    (SEARegularJetInstance.pair (prepared before).j (prepared before).jDot) _ four hfour
  change SEATangentPartialInstance.decode p four.val=
    fourth (SEARegularJetInstance.mathematical p input) ell s
      ⟨(gg.val : ZMod p),((prepared before).gDot.val : ZMod p)⟩
      ⟨((prepared before).j.val : ZMod p),((prepared before).jDot.val : ZMod p)⟩ at fourLaw
  dsimp only [Prepared.map] at qLaw jLaw hLaw gdLaw jdLaw
  rw [gLaw,gdLaw,jLaw,jdLaw] at fourLaw
  have fv := congrArg TrivSqZeroExt.fst fourLaw
  have fd := congrArg TrivSqZeroExt.snd fourLaw
  have finishLaw := finish_decodes _ _ _ (SEARegularScalarInstance.meaning csharp p bits columns input bounded)
    ell s (prepared before).q (prepared before).j (prepared before).h
    (SEARegularJetInstance.value four) (SEARegularJetInstance.tangent four) _ after hfinish
  change ((SEARegularJetInstance.value four).val : ZMod p)=_ at fv
  change ((SEARegularJetInstance.tangent four).val : ZMod p)=_ at fd
  rw [qLaw,jLaw,hLaw,fv,fd] at finishLaw
  rw [← equal]
  exact finishLaw

end Cryptopals.SEARegularTargetSemantics
