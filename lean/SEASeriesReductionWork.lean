import SchoofCrtStepWork
import SubgroupCrt57

set_option autoImplicit false

/-! The eta series coefficient rings over Z and Z/m. C#'s two signed
remainders and intervening addition are retained; Python uses one Euclidean
remainder. No primality hypothesis is needed for coefficient reduction. -/
namespace Cryptopals.SEASeriesReductionWork

open SchoofCrtStepWork

structure Context where
  csharp : Bool
  modulus : Option Nat
  valid : ∀ p, modulus=some p → 2≤p

def normalize (context : Context) (value : Int) : Int :=
  match context.modulus with
  | none => value
  | some p => if context.csharp then SubgroupCrt57.normalizedTmod value p else value%p

def cost (context : Context) (value : Int) : Nat :=
  match context.modulus with
  | none => 1
  | some p => if context.csharp then
      charge value p+charge (value.tmod p) p+charge (value.tmod p+p) p+charge p 0+10
    else charge value p+3

def budget (context : Context) (inputBits : Nat) : Nat :=
  match context.modulus with
  | none => 1
  | some p => 4*(2*(inputBits+p.size+2)+1)^2+10

def outputBits (context : Context) (inputBits : Nat) : Nat :=
  match context.modulus with
  | none => inputBits
  | some p => p.size

def Bounded (values : List Int) (bits : Nat) : Prop := ∀ value∈values, value.natAbs.size≤bits

theorem getD_bits (values : List Int) (bits index : Nat) (bounded : Bounded values bits) :
    (values.getD index 0).natAbs.size≤bits := by
  by_cases inside : index<values.length
  · rw [List.getD_eq_getElem _ _ inside]
    exact bounded _ (List.getElem_mem inside)
  · rw [List.getD_eq_default _ _ (by omega)]
    simp

theorem integer_exact (context : Context) (value : Int) (integer : context.modulus=none) :
    normalize context value=value := by simp only [normalize,integer]

theorem modular_exact (context : Context) (value : Int) (p : Nat) (modular : context.modulus=some p) :
    normalize context value=value%(p : Int) := by
  have positive : (0 : Int)<p := by have := context.valid p modular; omega
  simp only [normalize,modular]
  split
  · exact SubgroupCrt57.normalized_tmod_eq_emod value p positive
  · rfl

theorem canonical (context : Context) (value : Int) (p : Nat) (modular : context.modulus=some p) :
    0≤normalize context value ∧ normalize context value<(p : Int) := by
  have positive : (0 : Int)<p := by have := context.valid p modular; omega
  rw [modular_exact context value p modular]
  exact ⟨Int.emod_nonneg _ (by omega),Int.emod_lt_of_pos _ positive⟩

theorem output_bits (context : Context) (value : Int) (inputBits : Nat)
    (bounded : value.natAbs.size≤ inputBits) :
    (normalize context value).natAbs.size≤outputBits context inputBits := by
  cases modular : context.modulus with
  | none => simpa only [outputBits,modular,integer_exact context value modular] using bounded
  | some p =>
      rw [outputBits,modular]
      exact canonical_bits _ p p.size (canonical context value p modular) (Nat.le_refl _)

theorem signed_remainder_bits (value : Int) (p : Nat) (positive : 0<p) :
    (value.tmod (p : Int)).natAbs.size≤p.size := by
  rw [Int.natAbs_tmod,Int.natAbs_natCast]
  exact (Nat.size_le_size (Nat.le_of_lt (Nat.mod_lt _ positive)))

theorem shifted_remainder_bits (value : Int) (p : Nat) (positive : 0<p) :
    (value.tmod (p : Int)+(p : Int)).natAbs.size≤p.size+1 := by
  have r := signed_remainder_bits value p positive
  have raw : (value.tmod (p : Int)).natAbs<2^p.size := Nat.size_le.mp r
  have field : p<2^p.size := Nat.size_le.mp (Nat.le_refl _)
  have triangle := Int.natAbs_add_le (value.tmod p) p
  simp only [Int.natAbs_natCast] at triangle
  apply Nat.size_le.mpr
  rw [pow_succ]
  omega

theorem complete_cost (context : Context) (value : Int) (inputBits : Nat)
    (bounded : value.natAbs.size≤ inputBits) : cost context value≤budget context inputBits := by
  cases modular : context.modulus with
  | none => simp only [cost,budget,modular,le_refl]
  | some p =>
      have positive : 0<p := by have := context.valid p modular; omega
      let bits := inputBits+p.size+2
      have field : (p : Int).natAbs.size≤bits := by simp only [Int.natAbs_natCast]; dsimp only [bits]; omega
      have raw := signed_remainder_bits value p positive
      have shifted := shifted_remainder_bits value p positive
      have first := charge_bound value p bits (by dsimp only [bits]; omega) field
      have second := charge_bound (value.tmod p) p bits (by dsimp only [bits]; omega) field
      have third := charge_bound (value.tmod p+p) p bits (by dsimp only [bits]; omega) field
      have fourth := charge_bound p 0 bits field (by simp)
      simp only [cost,budget,modular]
      split <;> dsimp only [bits] at * <;> omega

theorem host_agreement (left right : Context) (value : Int) (same : left.modulus=right.modulus) :
    normalize left value=normalize right value := by
  cases modular : left.modulus with
  | none => rw [integer_exact left value modular,integer_exact right value (same.symm.trans modular)]
  | some p => rw [modular_exact left value p modular,modular_exact right value p (same.symm.trans modular)]

structure Report where
  values : List Int
  work : Nat

def array (context : Context) : List Int → Report
  | [] => ⟨[],1⟩
  | value::rest =>
      let later := array context rest
      ⟨normalize context value::later.values,cost context value+2+later.work⟩

def arrayBudget (context : Context) (length inputBits : Nat) : Nat := length*(budget context inputBits+2)+1

theorem array_erasure (context : Context) (values : List Int) :
    (array context values).values=values.map (normalize context) := by
  induction values with
  | nil => rfl
  | cons value rest ih => simp only [array,List.map_cons,ih]

theorem array_length (context : Context) (values : List Int) :
    (array context values).values.length=values.length := by rw [array_erasure,List.length_map]

theorem array_cost (context : Context) (values : List Int) (inputBits : Nat) (bounded : Bounded values inputBits) :
    (array context values).work≤arrayBudget context values.length inputBits := by
  induction values with
  | nil => simp only [array,arrayBudget,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons value rest ih =>
      have first := complete_cost context value inputBits (bounded value List.mem_cons_self)
      have later := ih (fun x member => bounded x (List.mem_cons_of_mem value member))
      simp only [array,arrayBudget,List.length_cons,Nat.add_mul,Nat.one_mul] at *
      omega

theorem array_bits (context : Context) (values : List Int) (inputBits : Nat) (bounded : Bounded values inputBits) :
    Bounded (array context values).values (outputBits context inputBits) := by
  rw [array_erasure]
  intro value member
  obtain ⟨original,inside,rfl⟩ := List.mem_map.mp member
  exact output_bits context original inputBits (bounded original inside)

theorem integer_array (context : Context) (values : List Int) (integer : context.modulus=none) :
    (array context values).values=values := by
  rw [array_erasure]
  have identity : normalize context=id := funext (fun value => integer_exact context value integer)
  rw [identity,List.map_id]

theorem modular_array (context : Context) (values : List Int) (p : Nat) (modular : context.modulus=some p) :
    (array context values).values=values.map (fun value => value%(p : Int)) := by
  rw [array_erasure]
  exact List.map_congr_left (fun value _ => modular_exact context value p modular)

end Cryptopals.SEASeriesReductionWork
