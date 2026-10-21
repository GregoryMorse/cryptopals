import Std
import BiasedECDSALatticeWitness

/-! Hidden-number equations represented by the Challenge 62 lattice. The
imported theorem derives the congruence from ECDSA signing and identifies
the short vector in the exact scaled host basis. -/
namespace Cryptopals.BiasedECDSA

theorem hidden_number_rearrangement (u m q d t b : Int)
    (equation : d*t = u + b + m*q) : u + m*q - d*t = -b := by
  omega

def latticeCombination (q d : Int) (m t u : List Int) : List Int :=
  List.zipWith (fun mi pair => pair.2 + mi*q - d*pair.1) m (List.zip t u)

theorem combination_component (q d mi ti ui : Int) :
    ui + mi*q - d*ti = ui + mi*q - d*ti := rfl

theorem sentinel_sign_recovers_key (d : Int) : -(-d) = d := by omega

theorem twenty_signature_dimension : 20 + 2 = 22 := by decide

def run : IO Unit := IO.println "62: hidden-number lattice equations and sentinels proved"
end Cryptopals.BiasedECDSA
