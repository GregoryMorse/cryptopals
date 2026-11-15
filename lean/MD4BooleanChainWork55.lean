import MD4BooleanWork55

set_option autoImplicit false
set_option Elab.async false

/-! Logical interfaces for source-sized conjunctions. Only abstract Boolean
reports are simplified here; concrete word circuits remain opaque. -/
namespace Cryptopals.MD4BooleanChainWork55

open MD4StepWork55 MD4BooleanWork55

theorem two_spec (a b : Unit → Report Bool) :
    (shortAll [a,b]).value = true ↔ (a ()).value = true ∧ (b ()).value = true := by
  simp only [short_all_result, all_result, List.map_cons, List.map_nil, List.all_cons,
    List.all_nil, id, Bool.and_true, Bool.and_eq_true]

theorem three_spec (a b c : Unit → Report Bool) :
    (shortAll [a,b,c]).value = true ↔
      (a ()).value = true ∧ (b ()).value = true ∧ (c ()).value = true := by
  simp only [short_all_result, all_result, List.map_cons, List.map_nil, List.all_cons,
    List.all_nil, id, Bool.and_true, Bool.and_eq_true]

theorem four_spec (a b c d : Unit → Report Bool) :
    (shortAll [a,b,c,d]).value = true ↔
      (a ()).value = true ∧ (b ()).value = true ∧ (c ()).value = true ∧ (d ()).value = true := by
  simp only [short_all_result, all_result, List.map_cons, List.map_nil, List.all_cons,
    List.all_nil, id, Bool.and_true, Bool.and_eq_true]

theorem seven_spec (a b c d e f g : Unit → Report Bool) :
    (shortAll [a,b,c,d,e,f,g]).value = true ↔
      (a ()).value = true ∧ (b ()).value = true ∧ (c ()).value = true ∧
      (d ()).value = true ∧ (e ()).value = true ∧ (f ()).value = true ∧ (g ()).value = true := by
  simp only [short_all_result, all_result, List.map_cons, List.map_nil, List.all_cons,
    List.all_nil, id, Bool.and_true, Bool.and_eq_true]

theorem eight_spec (a b c d e f g h : Unit → Report Bool) :
    (shortAll [a,b,c,d,e,f,g,h]).value = true ↔
      (a ()).value = true ∧ (b ()).value = true ∧ (c ()).value = true ∧
      (d ()).value = true ∧ (e ()).value = true ∧ (f ()).value = true ∧
      (g ()).value = true ∧ (h ()).value = true := by
  simp only [short_all_result, all_result, List.map_cons, List.map_nil, List.all_cons,
    List.all_nil, id, Bool.and_true, Bool.and_eq_true]

end Cryptopals.MD4BooleanChainWork55
