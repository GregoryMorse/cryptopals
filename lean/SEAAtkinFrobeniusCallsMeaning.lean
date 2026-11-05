import SEAAtkinFrobeniusCallsWork
import SEAAtkinFrobeniusScanMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Consecutive retained-cache calls return exactly the existing source
Frobenius polynomials, in request order, regardless of prior cache length. -/
namespace Cryptopals.SEAAtkinFrobeniusCallsMeaning

open SchoofModularProductWork SEAAtkinFrobeniusSeedWork SEAAtkinFrobeniusScanWork SEAAtkinFrobeniusCallsWork
open SEAAtkinMutableCache SEAAtkinSourceCache

theorem from_prefix (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (requests : List Nat) (count : Nat) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) (powers : state.powers=towerPrefix p input.initial count)
    (nonempty : 0<count) :
    ((calls host p input requests state).state.powers,(calls host p input requests state).values)=
      (towerPrefix p input.initial (max count (largest requests)),requests.map (sourcePower p input.initial)) := by
  induction requests generalizing count state with
  | nil => simpa only [calls,largest,Nat.max_zero,List.map_nil] using congrArg (fun values => (values,[])) powers
  | cons iterations rest ih =>
      let current := scan host p input 0 iterations x state
      have first : (current.state.powers,current.value)=
          (towerPrefix p input.initial (max count iterations.size),sourcePower p input.initial iterations) :=
        SEAAtkinFrobeniusScanMeaning.call_from_prefix host p input iterations count state correct powers nonempty
      have currentCorrect : Reciprocal p input.initial current.state.cache :=
        SEAAtkinFrobeniusScanWork.reciprocal host p input 0 iterations x state correct
      have later := ih (max count iterations.size) current.state currentCorrect (congrArg Prod.fst first) (by omega)
      have maxes : max (max count iterations.size) (largest rest)=max count (largest (iterations::rest)) := by
        simp only [largest]
        omega
      have laterPowers : (calls host p input rest current.state).state.powers=
          towerPrefix p input.initial (max (max count iterations.size) (largest rest)) := congrArg Prod.fst later
      have laterValues : (calls host p input rest current.state).values=rest.map (sourcePower p input.initial) := congrArg Prod.snd later
      have firstValue : current.value=sourcePower p input.initial iterations := congrArg Prod.snd first
      change ((calls host p input rest current.state).state.powers,
        current.value::(calls host p input rest current.state).values)=_
      rw [laterPowers,laterValues,firstValue,maxes]
      rfl

theorem values_exact (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (input : Input p)
    (requests : List Nat) (count : Nat) (state : Runtime)
    (correct : Reciprocal p input.initial state.cache) (powers : state.powers=towerPrefix p input.initial count)
    (nonempty : 0<count) :
    (calls host p input requests state).values=requests.map (sourcePower p input.initial) :=
  congrArg Prod.snd (from_prefix host p input requests count state correct powers nonempty)

end Cryptopals.SEAAtkinFrobeniusCallsMeaning
