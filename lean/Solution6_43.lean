import DSAAlgebra

set_option autoImplicit false

namespace Cryptopals.SmallNonceDSA
open Cryptopals.DSAAlgebra

def recoverPrivate (hash s nonce inverseR q : Int) := ((s * nonce - hash) * inverseR) % q

theorem private_recovery_congruence (hash privateKey r s nonce inverseR q : Int)
    (signed : Congruent (s * nonce) (hash + privateKey * r) q)
    (unit : Congruent (r * inverseR) 1 q) :
    Congruent ((s * nonce - hash) * inverseR) privateKey q := by
  have removed := congruent_sub (s * nonce) (hash + privateKey * r) hash hash q signed rfl
  have removed' : Congruent (s * nonce - hash) (privateKey * r) q := by
    rw [show hash + privateKey * r - hash = privateKey * r by omega] at removed
    exact removed
  exact (congruent_mul _ _ inverseR inverseR q removed' rfl).trans
    (inverse_cancels privateKey r inverseR q unit)

theorem private_recovery_exact (hash privateKey r s nonce inverseR q : Int)
    (range : 0 ≤ privateKey ∧ privateKey < q)
    (signed : Congruent (s * nonce) (hash + privateKey * r) q)
    (unit : Congruent (r * inverseR) 1 q) :
    recoverPrivate hash s nonce inverseR q = privateKey := by
  have recovered := private_recovery_congruence hash privateKey r s nonce inverseR q signed unit
  unfold Congruent at recovered
  simpa [recoverPrivate, Int.emod_eq_of_lt range.1 range.2] using recovered

theorem search_contains_small_nonce (nonce : Nat) (nonzero : 0 < nonce) (small : nonce < 65536) :
    nonce ∈ List.range 65536 ∧ 0 < nonce := ⟨List.mem_range.mpr small, nonzero⟩

theorem published_r_inverse :
    (548099063082341131477253921760299949438196259240 : Int) *
      0x5af7c1fcbdb056165bd90286f11f890de652e39d %
      0xf4f47f05794b256174bba6e9b396a7707e563c5b = 1 := by decide +kernel

theorem published_recovery :
    recoverPrivate 0xd2d0714f014a9784047eaeccf956520045c45265
      857042759984254168557880549501802188789837994940 16575
      0x5af7c1fcbdb056165bd90286f11f890de652e39d
      0xf4f47f05794b256174bba6e9b396a7707e563c5b =
      0x15fb2873d16b3e129ff76d0918fd7ada54659e49 := by
  decide +kernel

def run : IO Unit := IO.println "DSA nonce equation: private key recovered from known k; published k = 16575"
end Cryptopals.SmallNonceDSA
